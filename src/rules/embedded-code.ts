import { lstatSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';

import { isSafePathTarget, type ShellProgram } from '../lib/bash';
import { UNKNOWN_STARTUP } from '../lib/bash/startup';
import { analyzeCode } from '../lib/code/analyze';
import { interpreterInput } from '../lib/code/carriers';
import type { FlagPaths } from '../lib/code/interpreter/flags';
import { capitalizedLauncher, runtimeFamily } from '../lib/code/interpreter/names';
import { resolvePackageJsonModule } from '../lib/code/package-json-module';
import { processEnvironmentReason } from '../lib/code/process-environment';
import type { CodeLanguage, CodeOperation } from '../lib/code/types';
import type { ReviewedModule, SafePathsConfig } from '../lib/config';
import { allow, deny, merge, warn, type Decision } from '../lib/decision';
import { STARTUP_VARIABLES } from '../lib/interpreter-startup';
import {
  earlierWriter,
  HARMLESS_COMMANDS,
  miseBenign,
  readOnlyCommand,
  WRITE_REDIRECTS,
} from '../lib/mise/earlier-commands';
import { miseTrustProgramReason } from '../lib/mise/trust-program';
import { applyShellBypass } from './bash-bypass';
import { transferDecision } from './file-transfer';
import { listProtect } from './list-protect';
import { pathProtect } from './path-protect';
import { readProtect } from './read-protect';
import { reviewedModuleVerdict } from './reviewed-module';
import { setsTemporaryDirectory } from './temp-environment';

interface CodePolicy {
  readonly safePaths: SafePathsConfig;
  readonly reviewedModules: readonly ReviewedModule[];
  /** Earlier command in the same program that can write files; null when none can. */
  readonly priorWriter?: string | null;
  /** Any other command in the program that can write files, whether it runs before or after. */
  readonly concurrentWriter?: string | null;
  readonly cwd: string | null;
  readonly inspectCommand: (command: string, cwd: string | null) => Decision;
}

const startupHarmlessCommand = (command: ShellProgram['invocations'][number]): boolean =>
  miseBenign(command) || HARMLESS_COMMANDS.has(command.head) || readOnlyCommand(command);

const checkedStartupContextChanged = (
  program: ShellProgram,
  invocation: ShellProgram['invocations'][number],
): boolean => {
  if (
    program.redirects.some(
      (redirect) =>
        WRITE_REDIRECTS.has(redirect.op) &&
        (redirect.beforeInvocationId === undefined ||
          redirect.beforeInvocationId <= invocation.id ||
          invocation.background === true ||
          (invocation.pipeline !== undefined && redirect.pipeline?.id === invocation.pipeline.id)),
    )
  ) {
    return true;
  }

  if (
    [...invocation.bindings].some(
      ([name, binding]) =>
        binding.inherited !== true &&
        (name.startsWith('MISE_') ||
          name.startsWith('__MISE') ||
          name.startsWith('XDG_') ||
          name === 'HOME'),
    )
  ) {
    return true;
  }

  for (const command of program.invocations) {
    const mayPrecede =
      command.id < invocation.id ||
      invocation.background === true ||
      (invocation.pipeline !== undefined && command.pipeline?.id === invocation.pipeline.id);

    if (command.id !== invocation.id && mayPrecede && !startupHarmlessCommand(command)) {
      // Another executable can change configuration before mise reads it.
      return true;
    }
  }

  return false;
};

const uncertainContext = (invocation: ShellProgram['invocations'][number]): boolean =>
  invocation.startup.kind === 'unverified' ||
  [...invocation.bindings].some(
    ([name, binding]) =>
      STARTUP_VARIABLES.has(name) || (name === 'HOME' && binding.range.end !== 0),
  );

const codeDeny = (message: string): Decision =>
  deny(
    'embedded-code',
    `${message} Tripwire could not complete inline-code inspection. Use a supported command or a dedicated file tool. Named script files follow the normal tool policy; their contents are not inspected.`,
  );

const canonicalPath = (target: string): string | null => {
  let current = target;
  const suffix: string[] = [];

  for (let depth = 0; depth < 256; depth += 1) {
    try {
      return path.join(realpathSync(current), ...suffix.toReversed());
    } catch (cause) {
      if (!(cause instanceof Error) || !('code' in cause) || cause.code !== 'ENOENT') {
        return null;
      }
    }

    try {
      if (lstatSync(current).isSymbolicLink()) {
        return null;
      }
    } catch (cause) {
      if (!(cause instanceof Error) || !('code' in cause) || cause.code !== 'ENOENT') {
        return null;
      }
    }

    const parent = path.dirname(current);

    if (parent === current) {
      return null;
    }

    suffix.push(path.basename(current));
    current = parent;
  }

  return null;
};

const safeDeletion = (target: string, policy: CodePolicy): boolean => {
  if ((policy.cwd === null && !path.isAbsolute(target)) || target === '' || target.includes('\0')) {
    return false;
  }

  const resolved = canonicalPath(
    policy.cwd === null ? path.resolve(target) : path.resolve(policy.cwd, target),
  );

  const base = policy.cwd === null ? null : canonicalPath(policy.cwd);

  if (
    resolved === null ||
    (policy.cwd !== null && base === null) ||
    resolved === path.parse(resolved).root ||
    resolved === base
  ) {
    return false;
  }

  // Classify the real target in the same absolute/relative scope as the submitted path.
  if (!path.isAbsolute(target) && base === null) {
    return false;
  }

  const actual =
    base === null || path.isAbsolute(target) ? resolved : path.relative(base, resolved);

  const relativeScope =
    !path.isAbsolute(target) && isSafePathTarget(target, policy.safePaths.relative, []);

  return relativeScope
    ? isSafePathTarget(actual, policy.safePaths.relative, [])
    : isSafePathTarget(resolved, [], policy.safePaths.absolute);
};

const quoteArgument = (argument: string): string =>
  `'${argument.replaceAll("'", String.raw`'\''`)}'`;

// Node picks the loader from the real file name, so only a regular .json file loads as data.
const jsonModuleDecision = (target: string): Decision => {
  try {
    const resolved = realpathSync(target);

    if (path.extname(resolved) !== '.json' || !lstatSync(resolved).isFile()) {
      return codeDeny('JSON imports must resolve to a regular .json file.');
    }

    return merge([readProtect({ file_path: target }), readProtect({ file_path: resolved })]);
  } catch {
    return codeDeny('JSON import target could not be verified.');
  }
};

const localModuleDecision = (
  target: string,
  reviewed: readonly ReviewedModule[],
  priorWriter: string | null,
): Decision => {
  const verdict = reviewedModuleVerdict(target, reviewed, priorWriter);

  if (verdict.kind === 'warn') {
    return warn('reviewed-module-unpinned', verdict.message);
  }

  return verdict.kind === 'deny' ? codeDeny(verdict.message) : allow('embedded-code');
};

const isDirectory = (target: string): boolean => {
  try {
    return statSync(target).isDirectory();
  } catch {
    return false;
  }
};

const pathDecision = (
  operation: Extract<CodeOperation, { path: string }>,
  target: string,
  cwd: string | null,
): Decision => {
  if (operation.kind !== 'read') {
    return pathProtect({ file_path: target, content: '' });
  }

  // Existence and inode metadata reveal no file contents or directory entries.
  // A later content read is a separate operation and still uses readProtect.
  if (operation.metadata === true) {
    return allow('embedded-code');
  }

  const read = readProtect({ file_path: target });

  return operation.listing === undefined
    ? read
    : merge([listProtect(target, operation.listing, cwd), read]);
};

const processDecision = (argv: readonly string[], policy: CodePolicy): Decision => {
  if (policy.cwd === null) {
    return codeDeny('The process has an unresolved working directory.');
  }

  const environmentReason = processEnvironmentReason(argv);

  return environmentReason === null
    ? policy.inspectCommand(argv.map((argument) => quoteArgument(argument)).join(' '), policy.cwd)
    : codeDeny(environmentReason);
};

const operationDecision = (operation: CodeOperation, originalPolicy: CodePolicy): Decision => {
  const policy = { ...originalPolicy, cwd: operation.cwd };

  if (policy.cwd !== null && policy.cwd !== originalPolicy.cwd && !isDirectory(policy.cwd)) {
    return codeDeny('The operation has an unresolved working directory.');
  }

  if (operation.kind === 'process') {
    return processDecision(operation.argv, policy);
  }

  if (operation.kind === 'transfer') {
    return transferDecision(
      operation.command,
      operation.sources,
      operation.destination,
      operation.cwd,
    );
  }

  if (operation.kind === 'json-package') {
    // Node resolves inline-source requires from the interpreter's startup cwd,
    // even after process.chdir.
    const target =
      originalPolicy.cwd === null
        ? null
        : resolvePackageJsonModule(operation.specifier, originalPolicy.cwd);

    return target === null
      ? codeDeny(
          `Package JSON ${JSON.stringify(operation.specifier)} does not resolve to one local file through node_modules or an exact package export.`,
        )
      : jsonModuleDecision(target);
  }

  if (policy.cwd === null && !path.isAbsolute(operation.path)) {
    return codeDeny('The operation has an unresolved working directory.');
  }

  const target =
    policy.cwd === null ? path.resolve(operation.path) : path.resolve(policy.cwd, operation.path);

  if (operation.kind === 'json-module') {
    return jsonModuleDecision(target);
  }

  if (operation.kind === 'local-module') {
    return localModuleDecision(
      target,
      originalPolicy.reviewedModules,
      originalPolicy.concurrentWriter ?? originalPolicy.priorWriter ?? null,
    );
  }

  if (
    (operation.kind === 'delete' || operation.kind === 'truncate') &&
    !safeDeletion(operation.path, policy)
  ) {
    return deny(
      'embedded-code',
      `${operation.kind} outside a verified safe scope: ${JSON.stringify(operation.path)}. Use a recoverable deletion tool or limit the target to a verified build, cache, or temporary path.`,
    );
  }

  return pathDecision(operation, target, policy.cwd);
};

const HARMLESS_MODULE_COMPANIONS = new Set<CodeOperation['kind']>([
  'read',
  'json-module',
  'json-package',
  'local-module',
]);

const inspectCode = (
  language: CodeLanguage,
  source: string,
  policy: CodePolicy,
  argv?: readonly (string | null)[],
): Decision => {
  const report = analyzeCode(language, source, argv ?? [], policy.cwd);

  if (report.gap !== null) {
    return codeDeny(report.gap);
  }

  if (
    (typeof policy.priorWriter === 'string' || typeof policy.concurrentWriter === 'string') &&
    report.operations.some(
      (operation) => operation.kind === 'read' && operation.listing?.snapshot === true,
    )
  ) {
    return codeDeny(
      'Other shell filesystem effects can change the inspected directory matches. Run the inline source as its own command.',
    );
  }

  const decisions = report.operations.map((operation) => operationDecision(operation, policy));

  // The same source could replace the module before it loads, so no write may accompany an import.
  if (
    report.operations.some((operation) => operation.kind === 'local-module') &&
    report.operations.some((operation) => !HARMLESS_MODULE_COMPANIONS.has(operation.kind))
  ) {
    decisions.push(
      codeDeny('A local module import cannot share a source with writes, deletes, or processes.'),
    );
  }

  return merge(decisions);
};

// Interpreter flags can name files the runtime writes or reads before the program runs.
const flagPathsDecision = (paths: FlagPaths, cwd: string | null): Decision => {
  const resolve = (value: string): string | null => {
    if (path.isAbsolute(value)) {
      return value;
    }

    return cwd === null ? null : path.resolve(cwd, value);
  };

  const checks = [
    ...paths.writes.map((value) => ({ value, access: 'write' as const })),
    ...paths.reads.map((value) => ({ value, access: 'read' as const })),
  ];

  return merge(
    checks.map(({ value, access }) => {
      const target = resolve(value);

      if (target === null) {
        return codeDeny(
          `Interpreter flag path ${JSON.stringify(value)} has an unresolved working directory.`,
        );
      }

      return access === 'write'
        ? pathProtect({ file_path: target, content: '' })
        : readProtect({ file_path: target });
    }),
  );
};

const embeddedCode = (program: ShellProgram, policy: CodePolicy): Decision => {
  const decisions: Decision[] = [];
  const trustReason = miseTrustProgramReason(program);

  if (trustReason !== null) {
    decisions.push(deny('mise-trust', trustReason));
  }

  for (const invocation of program.invocations) {
    const input = interpreterInput(invocation);
    const capitalized = capitalizedLauncher(invocation.head);

    if (capitalized !== null) {
      decisions.push(
        codeDeny(
          `The launcher ${invocation.head} is spelled with capitals, so its child command is not unwrapped for inspection. Write it as ${capitalized}.`,
        ),
      );
    }

    const localPolicy = {
      ...policy,
      cwd: invocation.cwd,
      priorWriter: earlierWriter(program, invocation),
      concurrentWriter: earlierWriter(program, invocation, 'any'),
    };

    if (input.kind === 'blocked') {
      decisions.push(applyShellBypass(program, codeDeny(input.reason)));
    } else if (input.paths !== undefined) {
      decisions.push(flagPathsDecision(input.paths, localPolicy.cwd));
    }

    if (input.kind === 'command') {
      if (uncertainContext(invocation) && input.requiresContext) {
        return codeDeny('The forwarded command has an unverified execution context.');
      }

      decisions.push(policy.inspectCommand(input.command, localPolicy.cwd));
    }

    if (input.kind === 'source') {
      if (invocation.startup.kind === 'unverified') {
        return codeDeny(invocation.startup.reason);
      }

      if (
        invocation.startup.kind === 'checked' &&
        checkedStartupContextChanged(program, invocation)
      ) {
        return codeDeny(
          'mise exec startup blocked: earlier commands, redirects, or environment assignments can change the inspected configuration.',
        );
      }

      if (uncertainContext(invocation)) {
        return codeDeny(UNKNOWN_STARTUP);
      }

      if (runtimeFamily(invocation.head) === 'bun' && localPolicy.priorWriter !== null) {
        return codeDeny(
          `bun loads bunfig.toml before inline source, and ${localPolicy.priorWriter} earlier in the same program can write it. Run the inline source as its own command.`,
        );
      }

      if (
        input.language === 'python' &&
        /\btempfile\b/u.test(input.source) &&
        setsTemporaryDirectory(program, input.source)
      ) {
        return codeDeny(
          'tempfile follows TMPDIR, TMP, and TEMP, which this command sets, so its directory is not verified.',
        );
      }

      decisions.push(inspectCode(input.language, input.source, localPolicy, input.argv));
    }
  }

  return decisions.length === 0 ? allow('embedded-code') : merge(decisions);
};

export { codeDeny, embeddedCode, inspectCode };

export type { CodePolicy };
