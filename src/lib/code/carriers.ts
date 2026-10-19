import path from 'node:path';

import type { ShellInvocation, ShellWord } from '../bash';
import { hasScriptOperand, SHELL_WRAPPER_HEADS } from '../bash/wrappers';
import {
  computedFlag,
  flagVerdict,
  mergePaths,
  noPaths,
  type FlagPaths,
} from './interpreter-flags';
import type { CodeLanguage } from './types';
import { uvInvocation, UV_ENVIRONMENT_GUIDANCE } from './uv';

type CarrierInvocation = Pick<ShellInvocation, 'head' | 'words' | 'tokens' | 'redirects'>;

type CodeInput =
  | {
      readonly kind: 'source';
      readonly language: CodeLanguage;
      readonly source: string;
      readonly argv?: readonly (string | null)[];
      readonly paths?: FlagPaths;
    }
  | {
      readonly kind: 'command';
      readonly command: string;
      readonly requiresContext: boolean;
      readonly paths?: FlagPaths;
    }
  | { readonly kind: 'blocked'; readonly reason: string }
  | { readonly kind: 'irrelevant'; readonly paths?: FlagPaths };

const irrelevant: CodeInput = { kind: 'irrelevant' };
const blocked = (reason: string): CodeInput => ({ kind: 'blocked', reason });

const interpreterLanguage = (head: string): CodeLanguage | null => {
  const name = path.posix.basename(head);

  if (/^(?:python|pypy)(?:[23](?:\.\d+)*t?)?$/u.test(name)) {
    return 'python';
  }

  if (['node', 'nodejs'].includes(name)) {
    return 'javascript';
  }

  if (['bun', 'deno', 'tsx', 'ts-node'].includes(name)) {
    return 'typescript';
  }

  return null;
};

const argumentValues = (words: readonly ShellWord[]): readonly (string | null)[] | null => {
  if (
    words.some(
      (word) =>
        word.kind !== 'literal' &&
        !(
          word.quoted &&
          (word.kind === 'trusted-temp-path' ||
            /^\$(?:[a-zA-Z_][a-zA-Z0-9_]*|\{[a-zA-Z_][a-zA-Z0-9_]*\})$/u.test(word.value))
        ),
    )
  ) {
    return null;
  }

  return words.map((word) => (word.kind === 'literal' ? word.value : null));
};

const standardInput = (invocation: CarrierInvocation, language: CodeLanguage): CodeInput => {
  const entry = invocation.words.findIndex((word) =>
    ['-', '/dev/stdin', '/dev/fd/0'].includes(word.value),
  );

  const trailing = argumentValues(entry === -1 ? [] : invocation.words.slice(entry + 1));

  if (trailing === null) {
    return blocked(
      'Interpreter argument expansion has an unresolved argument count. Quote scalar arguments and avoid array or unquoted expansions.',
    );
  }

  const argv = language === 'python' ? ['-', ...trailing] : [null, '-', ...trailing];

  const inputs = invocation.redirects.filter((redirect) =>
    ['<<', '<<<', '<', '<&'].includes(redirect.op),
  );

  if (inputs.length !== 1) {
    return blocked('Interpreter input is absent, piped, or redirected more than once.');
  }

  const [input] = inputs;

  if (input?.op === '<' && input.target.kind === 'literal') {
    return irrelevant;
  }

  if (input?.op === '<<' && input.heredoc !== undefined) {
    if (!input.heredoc.quoted && /[$`\\]/u.test(input.heredoc.content)) {
      return blocked('Unquoted interpreter heredoc can change during shell expansion.');
    }

    return { kind: 'source', language, source: input.heredoc.content, argv };
  }

  if (input?.op === '<<<' && input.target.kind === 'literal') {
    return { kind: 'source', language, source: input.target.value, argv };
  }

  return blocked('Interpreter input bytes are not available for inspection.');
};

// These options own the following token. Other runner flags do not need approval.
const VALUE_OPTIONS = new Set([
  '--require',
  '-r',
  '--import',
  '--loader',
  '--experimental-loader',
  '--preload',
  '--input-type',
  '-X',
  '-W',
  '--config',
  '--stack-trace-limit',
  '--cwd',
  '--filter',
  '-F',
  '--elide-lines',
  '--shell',
  '--test-name-pattern',
  '--test-skip-pattern',
  '--test-reporter',
  '--test-reporter-destination',
  '--test-concurrency',
  '--test-timeout',
  '--conditions',
  '-C',
  '--title',
  '--icu-data-dir',
  '--env-file',
  '--env-file-if-exists',
]);

const STARTUP_OPTIONS = new Set([
  '--config',
  '--tsconfig-override',
  '--require',
  '-r',
  '--import',
  '--loader',
  '--experimental-loader',
  '--preload',
  '--cwd',
  '--env-file',
  '--env-file-if-exists',
]);

const sourceFlag = (token: string, language: CodeLanguage, name: string): string | null => {
  const flags = language === 'python' ? ['-c'] : ['-e', '-p', '--eval', '--print'];

  if (flags.includes(token) || (name === 'deno' && token === 'eval')) {
    return '';
  }

  const prefixes = language === 'python' ? ['-c'] : ['--eval=', '--print=', '-e', '-p'];

  return (
    prefixes.find(
      (prefix) => token.startsWith(prefix) && (prefix.length > 2 || !token.startsWith('--')),
    ) ?? null
  );
};

// Deno options that only select output, type checking, or narrower runtime permissions. The
// source is the first word after them. Options that grant write, run, network, environment,
// foreign-function, or system access (including -A) are not accepted: the inspected source would
// no longer bound what the process can do.
const DENO_EVAL_OPTION =
  /^(?:-p|--print|--no-check|--check|-q|--quiet|--no-prompt|--no-remote|--no-npm|--no-lock|--cached-only|--ext=\w+|--deny-[a-z-]+(?:=\S*)?)$/u;

const DENO_READ_OPTION = /^--allow-read(?:=(?<paths>[^\s$`]+))?$/u;

interface DenoOptions {
  readonly offset: number;
  readonly reads: readonly string[];
}

const denoEvalOptions = (invocation: CarrierInvocation, index: number): DenoOptions | null => {
  let offset = 2;
  const reads: string[] = [];

  while (invocation.words[index + offset]?.value.startsWith('-') === true) {
    const option = invocation.words[index + offset];
    const read = option === undefined ? null : DENO_READ_OPTION.exec(option.value);

    if (option?.kind !== 'literal' || (!DENO_EVAL_OPTION.test(option.value) && read === null)) {
      return null;
    }

    reads.push(...(read?.groups?.['paths']?.split(',') ?? []));
    offset += 1;
  }

  return { offset, reads };
};

const isDenoEval = (invocation: CarrierInvocation, index: number): boolean =>
  path.posix.basename(invocation.head) === 'deno' && invocation.words[index + 1]?.value === 'eval';

const sourceInput = (
  invocation: CarrierInvocation,
  index: number,
  prefix: string,
  language: CodeLanguage,
  startup: boolean,
): CodeInput => {
  if (startup) {
    return blocked('Inline source has unverified interpreter startup options.');
  }

  const deno = isDenoEval(invocation, index)
    ? denoEvalOptions(invocation, index)
    : { offset: 2, reads: [] };

  if (deno === null) {
    return blocked(
      'Deno eval options can change startup or grant write, run, network, environment, or system access. Put only output options, --deny-*, or --allow-read before the source.',
    );
  }

  const sourceOffset = prefix === '' ? deno.offset : 1;
  const source = invocation.words[index + sourceOffset];

  if (source?.kind !== 'literal') {
    return blocked('Interpreter source or trailing arguments are not fully inspected.');
  }

  const trailing = invocation.words.slice(index + sourceOffset + 1);

  if (
    language !== 'python' &&
    trailing[0]?.value !== '--' &&
    trailing.some((word) => word.kind !== 'literal' || word.value.startsWith('-'))
  ) {
    return blocked(
      'Trailing interpreter options can change startup. Put literal program arguments after --.',
    );
  }

  if (language !== 'python' && trailing[0]?.value === '--') {
    trailing.shift();
  }

  const argv = argumentValues(trailing);

  if (argv === null) {
    return blocked(
      'Interpreter argument expansion has an unresolved argument count. Quote scalar arguments and avoid array or unquoted expansions.',
    );
  }

  return {
    kind: 'source',
    language,
    source: prefix === '' ? source.value : source.value.slice(prefix.length),
    argv: [language === 'python' ? '-c' : null, ...argv],
    ...(deno.reads.length > 0 && { paths: { reads: deno.reads, writes: [] } }),
  };
};

const entryInput = (
  invocation: CarrierInvocation,
  token: string,
  next: string | undefined,
  language: CodeLanguage,
): CodeInput | null => {
  if (['-', '/dev/stdin', '/dev/fd/0'].includes(token)) {
    return standardInput(invocation, language);
  }

  if (token === '--') {
    return next === '-' ? standardInput(invocation, language) : irrelevant;
  }

  if (language === 'python' && token.startsWith('-m')) {
    return irrelevant;
  }

  if (!token.startsWith('-')) {
    return irrelevant;
  }

  if (language === 'python' && /^-[^-]*c/u.test(token)) {
    return blocked('Combined Python source flags require inspection.');
  }

  return null;
};

// A script operand that starts with a literal path character cannot become an option.
const hasLiteralOperandPrefix = (word: ShellWord): boolean => /^["']?[\w./~]/u.test(word.source);

interface ScanState {
  commandMode: boolean;
  computed: boolean;
  paths: FlagPaths;
  startup: boolean;
  testMode: boolean;
}

// After --test the runner treats the remaining words as test files, so a runtime substitution
// there is a program argument, but only a trailing operand: a computed word that could expand to a
// flag (a leading dash, or no literal path prefix) must follow a literal `--`, and no flag may
// follow a computed word. A script operand with a literal path prefix is a file, so its contents
// follow the normal file policy. Null means the word needs no further inspection.
const unresolvedArgument = (word: ShellWord, state: ScanState): CodeInput | null => {
  if (state.testMode) {
    if (computedFlag(word) || !hasLiteralOperandPrefix(word)) {
      return blocked(
        'A computed word after --test can expand to a flag that loads code or writes files. Put a literal -- before computed test operands.',
      );
    }

    state.computed = true;

    return null;
  }

  return hasLiteralOperandPrefix(word)
    ? irrelevant
    : blocked('Interpreter arguments contain runtime substitutions.');
};

// Judge one runner flag: it may not follow a computed operand, and a flag that loads code or names
// an output file has its value checked.
const scanFlag = (
  token: string,
  next: ShellWord | undefined,
  name: string,
  state: ScanState,
  valueSkip: number,
): { readonly skip: number; readonly input: CodeInput | null } => {
  if (state.computed) {
    return {
      skip: 0,
      input: blocked('A flag after a computed test operand can load code or write files.'),
    };
  }

  const verdict = flagVerdict(token, next, name);
  state.paths = mergePaths(state.paths, verdict.paths);

  return {
    skip: Math.max(verdict.skip, valueSkip),
    input: verdict.blocked === null ? null : blocked(verdict.blocked),
  };
};

const scanLiteral = (
  invocation: CarrierInvocation,
  language: CodeLanguage,
  state: ScanState,
  index: number,
): { readonly skip: number; readonly input: CodeInput | null } => {
  const name = path.posix.basename(invocation.head);
  const args = invocation.words.slice(1);
  const token = args[index]?.value ?? '';
  const prefix = sourceFlag(token, language, name);

  state.testMode ||= language !== 'python' && token === '--test';

  if (prefix !== null) {
    return { skip: 0, input: sourceInput(invocation, index, prefix, language, state.startup) };
  }

  if (name === 'bun' && token === 'run' && !state.commandMode) {
    state.commandMode = true;

    return { skip: 0, input: null };
  }

  const entry = entryInput(invocation, token, args[index + 1]?.value, language);

  if (entry !== null) {
    return {
      skip: 0,
      input: withContext(
        entry,
        state.startup,
        'Inline stdin source has unverified interpreter startup options.',
      ),
    };
  }

  const option = token.split('=')[0] ?? '';
  state.startup ||= STARTUP_OPTIONS.has(option) || (name === 'bun' && option === '-c');

  const valueSkip = VALUE_OPTIONS.has(option) && !token.includes('=') ? 1 : 0;

  return language === 'python'
    ? { skip: valueSkip, input: null }
    : scanFlag(token, args[index + 1], name, state, valueSkip);
};

const withPaths = (input: CodeInput, paths: FlagPaths): CodeInput => {
  if (paths.reads.length === 0 && paths.writes.length === 0) {
    return input;
  }

  if (input.kind === 'blocked') {
    return input;
  }

  return { ...input, paths: mergePaths(input.paths ?? noPaths, paths) };
};

// `deno test`, `deno run`, and the other subcommands take their flags after the subcommand. Only
// flags that name output files are inspected; the subcommand runs project code, not inline source.
const denoSubcommandInput = (invocation: CarrierInvocation): CodeInput | null => {
  const [, subcommand] = invocation.words;

  if (
    path.posix.basename(invocation.head) !== 'deno' ||
    subcommand?.kind !== 'literal' ||
    subcommand.value.startsWith('-') ||
    subcommand.value === 'eval'
  ) {
    return null;
  }

  let paths = noPaths;
  const words = invocation.words.slice(2);

  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];

    if (word?.kind !== 'literal' || word.value === '--') {
      break;
    }

    if (word.value.startsWith('-')) {
      const verdict = flagVerdict(word.value, words[index + 1], 'deno');

      if (verdict.blocked !== null) {
        return blocked(verdict.blocked);
      }

      paths = mergePaths(paths, verdict.paths);
      index += verdict.skip;
    }
  }

  return withPaths(irrelevant, paths);
};

const directInput = (invocation: CarrierInvocation, language: CodeLanguage): CodeInput => {
  const denoSubcommand = denoSubcommandInput(invocation);

  if (denoSubcommand !== null) {
    return denoSubcommand;
  }

  const args = invocation.words.slice(1);

  const state: ScanState = {
    commandMode: false,
    computed: false,
    paths: noPaths,
    startup: false,
    testMode: false,
  };

  for (let index = 0; index < args.length; index += 1) {
    const word = args[index];

    if (word === undefined) {
      break;
    }

    if (word.kind === 'literal') {
      const result = scanLiteral(invocation, language, state, index);

      if (result.input !== null) {
        return withPaths(result.input, state.paths);
      }

      index += result.skip;
    } else {
      const verdict = unresolvedArgument(word, state);

      if (verdict !== null) {
        return withPaths(verdict, state.paths);
      }
    }
  }

  if (
    state.commandMode ||
    args.some(
      (word) =>
        ['--help', '-h', '--version', '-V', '--test'].includes(word.value) ||
        (language !== 'python' && word.value === '-v'),
    )
  ) {
    return withPaths(irrelevant, state.paths);
  }

  return withPaths(
    withContext(
      standardInput(invocation, language),
      state.startup,
      'Inline stdin source has unverified interpreter startup options.',
    ),
    state.paths,
  );
};

const PACKAGE_LAUNCHERS = new Set([
  'poetry',
  'pipenv',
  'pipx',
  'npx',
  'bunx',
  'npm',
  'pnpm',
  'yarn',
]);

const LAUNCHER_VALUES = new Set([
  '--allow-build',
  '--cpu',
  '--os',
  '--libc',
  '--package',
  '-p',
  '--filter',
  '-F',
  '--dir',
  '-C',
  '--prefix',
  '--cwd',
]);

// Keep shell provenance until the child reaches its own script/source boundary.
const forwardedInput = (
  invocation: CarrierInvocation,
  words: readonly ShellWord[],
  depth: number,
): CodeInput => {
  if (words[0]?.kind !== 'literal') {
    return blocked('Forwarded command executable is unresolved.');
  }

  const child: CarrierInvocation = {
    head: words[0].value,
    words,
    tokens: words.map((word) => word.value),
    redirects: invocation.redirects,
  };

  const input = interpreterInput(child, depth + 1);
  const head = path.posix.basename(child.head);

  const requiresContext = SHELL_WRAPPER_HEADS.has(head)
    ? !hasScriptOperand(child)
    : ['rm', 'find', 'env', 'uv'].includes(head);

  return input.kind === 'irrelevant'
    ? {
        kind: 'command',
        ...(input.paths !== undefined && { paths: input.paths }),
        command: words
          .map((word) =>
            word.kind === 'literal'
              ? `'${word.value.replaceAll("'", String.raw`'\''`)}'`
              : `\${TRIPWIRE_UNRESOLVED}`,
          )
          .join(' '),
        requiresContext,
      }
    : input;
};

const withContext = (input: CodeInput, unsafe: boolean, reason: string): CodeInput =>
  unsafe && (input.kind === 'source' || (input.kind === 'command' && input.requiresContext))
    ? blocked(reason)
    : input;

const uvInput = (invocation: CarrierInvocation, depth: number): CodeInput => {
  const child = uvInvocation(invocation);

  if (child.kind !== 'command') {
    return child;
  }

  return withContext(
    forwardedInput(invocation, child.words, depth),
    child.unsafeInlineContext,
    `Inline source or command has an unverified uv execution context. ${UV_ENVIRONMENT_GUIDANCE}`,
  );
};

const PACKAGE_LIFECYCLE_COMMANDS = new Set([
  'install',
  'i',
  'add',
  'remove',
  'rm',
  'r',
  'un',
  'unlink',
  'link',
  'ln',
  'uninstall',
  'update',
  'upgrade',
  'ci',
  'run',
  'run-script',
]);

const packageShellInput = (words: readonly ShellWord[]): CodeInput =>
  words.length > 0 && words.every((word) => word.kind === 'literal')
    ? { kind: 'command', command: words.map((word) => word.value).join(' '), requiresContext: true }
    : blocked('Package shell source is unresolved.');

const packageCommandKind = (
  launcher: string,
  word: string,
  forwarded: boolean,
): 'lifecycle' | 'forward' | null => {
  if (forwarded) {
    return null;
  }

  if (['npm', 'pnpm', 'yarn'].includes(launcher) && PACKAGE_LIFECYCLE_COMMANDS.has(word)) {
    return 'lifecycle';
  }

  if (
    ['run', 'exec', 'x'].includes(word) ||
    (['pnpm', 'yarn'].includes(launcher) && word === 'dlx')
  ) {
    return 'forward';
  }

  return null;
};

const packageInput = (invocation: CarrierInvocation, depth: number): CodeInput => {
  const launcher = path.posix.basename(invocation.head);
  let index = launcher === 'bun' ? 2 : 1;
  let unsafeContext = false;
  let subcommand = false;
  let shellMode = false;

  for (; index < invocation.words.length; index += 1) {
    const word = invocation.words[index];

    if (word?.kind !== 'literal') {
      return blocked('Package command contains unresolved arguments.');
    }

    if (word.value === '--') {
      index += 1;
      break;
    }

    // Package lifecycle commands and named scripts are not executable operands.
    // Explicit exec/x forwarding still reaches the child's normal policy checks.
    const kind = packageCommandKind(launcher, word.value, subcommand);

    if (kind === 'lifecycle') {
      return irrelevant;
    }

    if (kind === 'forward') {
      subcommand = true;
    } else {
      if (!word.value.startsWith('-')) {
        break;
      }

      if (launcher === 'pnpm' && ['-c', '--shell-mode'].includes(word.value)) {
        shellMode = true;
      } else if (['-c', '--call'].includes(word.value)) {
        const source = invocation.words[index + 1];

        return source?.kind === 'literal'
          ? withContext(
              { kind: 'command', command: source.value, requiresContext: true },
              unsafeContext,
              'Package shell source has an unverified execution context.',
            )
          : blocked('Package shell source is unresolved.');
      }

      const option = word.value.split('=')[0] ?? '';
      unsafeContext ||= ['--dir', '-C', '--prefix', '--cwd'].includes(option);

      if (LAUNCHER_VALUES.has(option) && !word.value.includes('=')) {
        index += 1;
      }
    }
  }

  const words = invocation.words.slice(index);

  return words.length === 0
    ? irrelevant
    : withContext(
        shellMode ? packageShellInput(words) : forwardedInput(invocation, words, depth),
        unsafeContext,
        'Forwarded inline source or command has an unverified package working directory.',
      );
};

const interpreterInput = (invocation: CarrierInvocation, depth = 0): CodeInput => {
  if (depth > 8) {
    return blocked('Interpreter wrapper depth exceeded.');
  }

  const name = path.posix.basename(invocation.head);

  if (name === 'uv') {
    return uvInput(invocation, depth);
  }

  if (name === 'bun' && invocation.tokens[1] === 'exec') {
    const source = invocation.words.at(2);

    return source?.kind === 'literal' && invocation.words.length === 3
      ? { kind: 'command', command: source.value, requiresContext: true }
      : blocked('Bun exec requires one literal shell program.');
  }

  if (PACKAGE_LAUNCHERS.has(name) || (name === 'bun' && invocation.tokens[1] === 'x')) {
    return packageInput(invocation, depth);
  }

  const language = interpreterLanguage(invocation.head);

  return language === null ? irrelevant : directInput(invocation, language);
};

export { interpreterInput, interpreterLanguage };
