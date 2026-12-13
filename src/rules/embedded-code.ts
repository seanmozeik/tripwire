import { lstatSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';

import { expandCandidates, isSafePathTarget, type ShellProgram } from '../lib/bash';
import { heredocChoices } from '../lib/bash/heredoc';
import { UNKNOWN_STARTUP } from '../lib/bash/startup';
import { analyzeCode } from '../lib/code/analyze';
import { interpreterInput } from '../lib/code/carriers';
import type { FlagPaths } from '../lib/code/interpreter/flags';
import type { InspectionContext } from '../lib/code/interpreter/host-store';
import { capitalizedLauncher, runtimeFamily } from '../lib/code/interpreter/names';
import {
  inheritedHome,
  uncertainContext,
  type InlineReads,
} from '../lib/code/interpreter/read-only';
import type { PrepareCommand } from '../lib/code/interpreter/repository-read';
import { resolvePackageJsonModule } from '../lib/code/package-json-module';
import { processEnvironmentReason } from '../lib/code/process-environment';
import type { CodeLanguage, CodeOperation } from '../lib/code/types';
import type { ReviewedModule, SafePathsConfig } from '../lib/config';
import { allow, deny, merge, warn, type Decision } from '../lib/decision';
import {
  earlierWriter,
  miseBenign,
  programWritesByRedirect,
  readOnlyCommand,
  WRITE_REDIRECTS,
} from '../lib/mise/earlier-commands';
import { miseTrustProgramReason } from '../lib/mise/trust-program';
import { applyShellBypass } from './bash-bypass';
import { transferDecision } from './file-transfer';
import { lazyCode } from './lazy-code';
import { listProtect } from './list-protect';
import { pathProtect } from './path-protect';
import { ReadChecks, readProtect } from './read-protect';
import { reviewModules, type ReviewedModuleVerdict } from './reviewed-module';
import { setsTemporaryDirectory } from './temp-environment';

interface CodePolicy extends InspectionContext {
  readonly reads?: InlineReads;
  readonly sourceCommand?: ShellProgram['invocations'][number];
  readonly safePaths: SafePathsConfig;
  readonly home?: string | null;
  readonly codeMode?: boolean;
  readonly reviewedModules: readonly ReviewedModule[];
  /** Earlier command in the same program that can write files; null when none can. */
  readonly priorWriter?: string | null;
  /** Any other command in the program that can write files, whether it runs before or after. */
  readonly concurrentWriter?: string | null;
  readonly cwd: string | null;
  readonly prepareCommand?: PrepareCommand;
  readonly inspectCommand: (command: string, cwd: string | null, writer?: boolean) => Decision;
}

const startupHarmlessCommand = (command: ShellProgram['invocations'][number]): boolean =>
  miseBenign(command) || readOnlyCommand(command);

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

const codeDeny = (message: string): Decision =>
  deny('embedded-code', `${message} Tripwire could not complete inline-code inspection.`);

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
const jsonModuleDecision = (target: string, reads: ReadChecks): Decision => {
  try {
    const resolved = realpathSync(target);

    if (path.extname(resolved) !== '.json' || !lstatSync(resolved).isFile()) {
      return codeDeny('JSON imports must resolve to a regular .json file.');
    }

    return merge([reads.check({ file_path: target }), reads.check({ file_path: resolved })]);
  } catch {
    return codeDeny('JSON import target could not be verified.');
  }
};

const localModuleDecision = (verdict: ReviewedModuleVerdict): Decision => {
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
  reads: ReadChecks,
): Decision => {
  if (operation.patch !== undefined) {
    const input = operation.patch.update
      ? { file_path: target, old_string: '', new_string: operation.patch.added }
      : { file_path: target, content: operation.patch.added };

    const protect = pathProtect(input);

    return protect.kind === 'allow' ? lazyCode(input) : protect;
  }

  if (operation.kind !== 'read') {
    return pathProtect({ file_path: target, content: '' });
  }

  // Existence and inode metadata reveal no file contents or directory entries.
  // A later content read is a separate operation and still uses readProtect.
  if (operation.metadata === true) {
    return allow('embedded-code');
  }

  const read = reads.check({ file_path: target });

  return operation.listing === undefined
    ? read
    : merge([listProtect(target, operation.listing, cwd), read]);
};

const processDecision = (
  operation: Extract<CodeOperation, { kind: 'process' }>,
  policy: CodePolicy,
): Decision => {
  const { argv, stdin } = operation;

  // RecordOperation has already proved that a child with null cwd is directory-independent.
  const environmentReason = processEnvironmentReason(argv, stdin);

  if (environmentReason !== null) {
    return codeDeny(environmentReason);
  }

  const command = argv.map((argument) => quoteArgument(argument)).join(' ');

  if (stdin === undefined) {
    return policy.inspectCommand(command, policy.cwd, typeof policy.priorWriter === 'string');
  }

  // Use the same carrier parser as a quoted heredoc. Its delimiter must
  // be distinct from every line of the supplied source.
  const lines = new Set(stdin.split('\n').map((line) => line.trim()));
  let delimiter = 'TRIPWIRE_STDIN';

  while (lines.has(delimiter)) {
    if (delimiter.length > 96) {
      return codeDeny('Ambiguous inline stdin delimiters.');
    }

    delimiter += '_';
  }

  if (stdin.endsWith('\\')) {
    return codeDeny('Incomplete inline stdin continuation.');
  }

  return policy.inspectCommand(
    `${command} <<'${delimiter}'\n${stdin}${stdin.endsWith('\n') ? '' : '\n'}${delimiter}`,
    policy.cwd,
    typeof policy.priorWriter === 'string',
  );
};

const operationDecision = (
  operation: CodeOperation,
  originalPolicy: CodePolicy,
  review: ReturnType<typeof reviewModules>,
  reads: ReadChecks,
): Decision => {
  const policy = { ...originalPolicy, cwd: operation.cwd };

  if (policy.cwd !== null && policy.cwd !== originalPolicy.cwd && !isDirectory(policy.cwd)) {
    return codeDeny('The operation has an unresolved working directory.');
  }

  if (operation.kind === 'shell') {
    return policy.inspectCommand(
      operation.command,
      policy.cwd,
      typeof policy.priorWriter === 'string',
    );
  }

  if (operation.kind === 'process') {
    return processDecision(operation, policy);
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
      : jsonModuleDecision(target, reads);
  }

  if (policy.cwd === null && !path.isAbsolute(operation.path)) {
    return codeDeny('The operation has an unresolved working directory.');
  }

  const target =
    policy.cwd === null ? path.resolve(operation.path) : path.resolve(policy.cwd, operation.path);

  if (operation.kind === 'json-module') {
    return jsonModuleDecision(target, reads);
  }

  if (operation.kind === 'local-module') {
    return localModuleDecision(review(target));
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

  return pathDecision(operation, target, policy.cwd, reads);
};

const HARMLESS_MODULE_COMPANIONS = new Set<CodeOperation['kind']>([
  'read',
  'json-module',
  'json-package',
  'local-module',
]);

type ChildOperation = Extract<CodeOperation, { kind: 'shell' | 'process' }>;

const childCommand = (argv: readonly string[]): string => {
  const [exe, option, body] = argv;

  if (exe === '/bin/sh' && option === '-c' && body !== undefined && argv.length === 3) {
    return body;
  }

  return argv.map((arg) => quoteArgument(arg)).join(' ');
};

const childMayWrite = (child: ChildOperation, policy: CodePolicy): boolean => {
  if (child.kind === 'process' && child.stdin !== undefined) {
    return true;
  }

  const command = child.kind === 'shell' ? child.command : childCommand(child.argv);
  const program = policy.prepareCommand?.(command, child.cwd);

  return (
    program === null ||
    program === undefined ||
    program.diagnostics.length > 0 ||
    programWritesByRedirect(program) ||
    program.invocations.some(
      (invocation) =>
        !startupHarmlessCommand(invocation) && policy.reads?.check(invocation) !== true,
    )
  );
};

// Siblings can run concurrently, including through Promise.all. A single
// possible writer affects every other child. Two writers affect each other.
const siblingWriters = (
  operations: readonly CodeOperation[],
  policy: CodePolicy,
): readonly ChildOperation[] => {
  const children = operations.filter(
    (op): op is ChildOperation => op.kind === 'shell' || op.kind === 'process',
  );

  if (children.length < 2) {
    return [];
  }

  const writers: ChildOperation[] = [];

  for (const child of children) {
    if (writers[0]?.group !== child.group && childMayWrite(child, policy)) {
      writers.push(child);

      if (writers.length === 2) {
        break;
      }
    }
  }

  return writers;
};

const conflictsWithSibling = (
  operation: CodeOperation,
  writers: readonly ChildOperation[],
): boolean => writers.some((writer) => !('group' in operation) || writer.group !== operation.group);

const sourceReport = (
  language: CodeLanguage,
  source: string,
  policy: CodePolicy,
  argv: readonly (string | null)[] | undefined,
  review: ReturnType<typeof reviewModules>,
) => {
  const report =
    policy.reads?.cached(policy.sourceCommand) ??
    analyzeCode(language, source, argv ?? [], policy.cwd, {
      home: policy.home ?? null,
      codeMode: policy.codeMode === true,
      codeModeStore: policy.codeModeStore,
      prepareCommand: policy.prepareCommand,
      isDataModule: (target) => review(target).kind === 'data',
    });

  if (policy.sourceCommand !== undefined) {
    policy.reads?.remember(policy.sourceCommand, report);
  }

  return report;
};

const inspectCode = (
  language: CodeLanguage,
  source: string,
  policy: CodePolicy,
  argv?: readonly (string | null)[],
): Decision => {
  const review = reviewModules(
    policy.reviewedModules,
    policy.concurrentWriter ?? policy.priorWriter ?? null,
  );

  const report = sourceReport(language, source, policy, argv, review);

  if (report.gap !== null) {
    const where = report.location;

    const hint =
      where === undefined
        ? ''
        : ` Check line ${String(where.line)}, column ${String(where.column)}.`;

    return codeDeny(report.gap + hint);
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

  const writes = report.operations.some((operation) =>
    ['write', 'delete', 'truncate', 'transfer'].includes(operation.kind),
  );

  const siblings = writes ? [] : siblingWriters(report.operations, policy);
  const nestedPolicy = { ...policy, priorWriter: 'an inline filesystem operation' };

  const decisions: Decision[] = [];
  const reads = new ReadChecks();

  for (const operation of report.operations) {
    const otherWriter = writes || conflictsWithSibling(operation, siblings);

    const decision = operationDecision(
      operation,
      otherWriter ? nestedPolicy : policy,
      review,
      reads,
    );

    if (decision.kind === 'deny') {
      return decision;
    }

    if (decision.kind !== 'allow') {
      decisions.push(decision);
    }
  }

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

const invocationPolicy = (
  program: ShellProgram,
  invocation: ShellProgram['invocations'][number],
  policy: CodePolicy,
  input: ReturnType<typeof interpreterInput>,
) => ({
  ...policy,
  ...(input.kind === 'source' &&
    (input.paths?.writes.length ?? 0) === 0 && { sourceCommand: invocation }),
  cwd: invocation.cwd,
  home: inheritedHome(invocation),
  priorWriter: policy.priorWriter ?? earlierWriter(program, invocation, 'earlier', policy.reads),
  // Keep the stricter isolation contract for local modules and filesystem
  // snapshots. A read-only summary only relaxes interpreter startup ordering.
  concurrentWriter: policy.concurrentWriter ?? earlierWriter(program, invocation, 'any'),
});

const inspectInvocation = (
  program: ShellProgram,
  invocation: ShellProgram['invocations'][number],
  policy: CodePolicy,
  decisions: Decision[],
): Decision | undefined => {
  const input = interpreterInput(invocation);
  const capitalized = capitalizedLauncher(invocation.head);

  if (capitalized !== null) {
    decisions.push(
      codeDeny(
        `The launcher ${invocation.head} is spelled with capitals, so its child command is not unwrapped for inspection. Write it as ${capitalized}.`,
      ),
    );
  }

  // Most commands have no inline source. Avoid repeated scans of unrelated
  // commands and redirects, particularly in long pipelines.
  if (input.kind === 'irrelevant' && input.paths === undefined) {
    return undefined;
  }

  const localPolicy = invocationPolicy(program, invocation, policy, input);

  if (input.kind === 'blocked') {
    decisions.push(applyShellBypass(program, codeDeny(input.reason)));
  } else if (input.paths !== undefined) {
    decisions.push(flagPathsDecision(input.paths, localPolicy.cwd));
  }

  if (input.kind === 'command') {
    if (uncertainContext(invocation) && input.requiresContext) {
      return codeDeny('The forwarded command has an unverified execution context.');
    }

    decisions.push(
      policy.inspectCommand(input.command, localPolicy.cwd, localPolicy.priorWriter !== null),
    );
  }

  if (input.kind === 'source') {
    if (invocation.startup.kind === 'unverified') {
      return codeDeny(invocation.startup.reason);
    }

    if (
      invocation.startup.kind === 'checked' &&
      (typeof policy.priorWriter === 'string' || checkedStartupContextChanged(program, invocation))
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

  return undefined;
};

// The runtime launcher, its flags and its embedded source must agree for
// every reachable directory. Share the candidate budget with computed words.
const sourceCandidates = (invocation: ShellProgram['invocations'][number]) => {
  const variants = expandCandidates(invocation) ?? [invocation];
  const input = invocation.redirects.find((item) => item.heredoc?.bindings !== undefined);

  if (input?.heredoc === undefined) {
    return variants;
  }

  const sources = heredocChoices(
    input.heredoc,
    invocation.bindings,
    Math.floor(32 / variants.length),
  );

  if (sources === null) {
    return variants;
  }

  const result: ShellProgram['invocations'][number][] = [];

  for (const variant of variants) {
    for (const content of sources) {
      const replacement = { ...input, heredoc: { content, quoted: true } };
      result.push({
        ...variant,
        redirects: variant.redirects.map((item) => (item === input ? replacement : item)),
      });
    }
  }

  return result;
};

const inlineCandidates = (invocation: ShellProgram['invocations'][number]) => {
  if (runtimeFamily(invocation.head) === null) {
    return [invocation];
  }

  const variants = sourceCandidates(invocation);
  const directories = invocation.cwdChoices;

  if (
    directories === undefined ||
    directories.length === 0 ||
    directories.length * variants.length > 32
  ) {
    return variants;
  }

  const combinations: ShellProgram['invocations'][number][] = [];

  for (const variant of variants) {
    for (const cwd of directories) {
      combinations.push({ ...variant, cwd, cwdChoices: undefined });
    }
  }

  return combinations;
};

const embeddedCode = (program: ShellProgram, policy: CodePolicy): Decision => {
  const decisions: Decision[] = [];
  const trustReason = miseTrustProgramReason(program);

  if (trustReason !== null) {
    decisions.push(deny('mise-trust', trustReason));
  }

  for (const invocation of program.invocations) {
    for (const candidate of inlineCandidates(invocation)) {
      const blocked = inspectInvocation(program, candidate, policy, decisions);

      if (blocked !== undefined) {
        return blocked;
      }
    }
  }

  return decisions.length === 0 ? allow('embedded-code') : merge(decisions);
};

export { codeDeny, embeddedCode, inspectCode };

export type { CodePolicy };
