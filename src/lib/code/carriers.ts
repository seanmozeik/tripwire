import type { ShellInvocation, ShellWord } from '../bash';
import { heredocSource } from '../bash/heredoc';
import { hasScriptOperand, SHELL_WRAPPER_HEADS } from '../bash/wrappers';
import { denoPlan } from './interpreter/deno';
import {
  computedFlag,
  flagVerdict,
  mergePaths,
  noPaths,
  type FlagPaths,
} from './interpreter/flags';
import {
  commandName,
  familyLanguage,
  isKnownLauncher,
  runtimeFamily,
  type RuntimeFamily,
} from './interpreter/names';
import { isInteractiveFlag, isScriptPath, optionKind, pythonOption } from './interpreter/options';
import type { CodeLanguage } from './types';
import { uvInvocation, UV_ENVIRONMENT_GUIDANCE } from './uv';

type CarrierInvocation = Pick<
  ShellInvocation,
  'head' | 'words' | 'tokens' | 'redirects' | 'bindings'
>;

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
  const family = runtimeFamily(head);

  return family === null ? null : familyLanguage(family);
};

// Only expand literal path components, with a fixed ceiling on both depth
// and output. No ranges, wildcards, quotes, variables or substitutions.
const bracePaths = (word: ShellWord): string[] | null => {
  if (
    word.quoted ||
    word.source !== word.value ||
    word.source.length > 2048 ||
    !word.source.includes('{') ||
    !/^[a-zA-Z0-9_./{},-]+$/u.test(word.source)
  ) {
    return null;
  }

  let cursor = 0;

  const group = (depth: number): string[] | null => {
    if (depth > 8) {
      return null;
    }

    let result = [''];

    while (cursor < word.source.length) {
      const part = word.source[cursor];

      if (part === ',' || part === '}') {
        break;
      }

      if (part === '{') {
        cursor += 1;
        const choices: string[] = [];
        let count = 0;

        for (;;) {
          const choice = group(depth + 1);

          if (choice === null || choice.includes('') || choices.length + choice.length > 128) {
            return null;
          }

          choices.push(...choice);
          count += 1;
          const delimiter = word.source[cursor];
          cursor += 1;

          if (delimiter === '}') {
            break;
          }

          if (delimiter !== ',') {
            return null;
          }
        }

        if (count < 2 || result.length * choices.length > 128) {
          return null;
        }

        result = result.flatMap((prefix) => choices.map((suffix) => prefix + suffix));
      } else {
        const start = cursor;

        while (cursor < word.source.length && !'{},'.includes(word.source[cursor] ?? '')) {
          cursor += 1;
        }

        const literal = word.source.slice(start, cursor);
        result = result.map((prefix) => prefix + literal);
      }
    }

    return result;
  };

  const values = group(0);

  return cursor === word.source.length ? values : null;
};

const argumentValues = (words: readonly ShellWord[]): readonly (string | null)[] | null => {
  const result: (string | null)[] = [];

  for (const word of words) {
    if (word.kind === 'literal') {
      result.push(word.value);
    } else if (
      word.quoted &&
      (word.kind === 'trusted-temp-path' ||
        /^\$(?:[a-zA-Z_][a-zA-Z0-9_]*|\{[a-zA-Z_][a-zA-Z0-9_]*\})$/u.test(word.value))
    ) {
      result.push(null);
    } else {
      const values = bracePaths(word);

      if (values === null || result.length + values.length > 128) {
        return null;
      }

      result.push(...values);
    }
  }

  return result;
};

const STDIN_ENTRIES = new Set(['-', '/dev/stdin', '/dev/fd/0']);

const pythonStdin = (source: string, skipHeader: boolean): string | null => {
  // The coding cookie affects byte decoding before Python tokenizes the file.
  // Only analyze source that the interpreter will decode as UTF-8 or ASCII.
  const body = skipHeader ? source.replace(/^[^\r\n]*(?:\r\n?|\n|$)/u, '\n') : source;
  const lines = body.split(/\r\n?|\n/u, 3).slice(skipHeader ? 1 : 0, skipHeader ? 3 : 2);

  for (const line of lines) {
    const encoding = /^[\uFEFF \t\f]*#.*?coding[:=][ \t]*(?<encoding>[\w.-]+)/u.exec(line)
      ?.groups?.['encoding'];

    if (encoding !== undefined && !/^(?:utf[-_]?8|ascii|us-ascii)$/iu.test(encoding)) {
      return null;
    }
  }

  return body;
};

const stdinArguments = (
  language: CodeLanguage,
  operand: string | undefined,
  trailing: readonly (string | null)[],
) => {
  if (language === 'python') {
    return [operand ?? '', ...trailing];
  }

  return operand === undefined ? [null] : [null, operand, ...trailing];
};

const stdinBytes = (
  input: CarrierInvocation['redirects'][number] | undefined,
  bindings: CarrierInvocation['bindings'],
): string | null => {
  if (input?.op === '<<' && input.heredoc !== undefined) {
    return heredocSource(input.heredoc, bindings);
  }

  return input?.op === '<<<' && input.target.kind === 'literal' ? input.target.value : null;
};

const standardInput = (
  invocation: CarrierInvocation,
  language: CodeLanguage,
  entry = -1,
  skipHeader = false,
): CodeInput => {
  const trailing = argumentValues(entry === -1 ? [] : invocation.words.slice(entry + 1));

  if (trailing === null) {
    return blocked(
      'Interpreter argument expansion has an unresolved argument count. Quote scalar arguments and avoid array or unquoted expansions.',
    );
  }

  // With no explicit "-" Python sets argv[0] to the empty string and
  // Node supplies only the executable. A device operand keeps its name.
  const operand = invocation.words[entry]?.value;

  const argv = stdinArguments(language, operand, trailing);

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

  const decoded = stdinBytes(input, invocation.bindings);

  if (decoded === null) {
    return blocked(
      input?.op === '<<'
        ? 'Unquoted interpreter heredoc can change during shell expansion. Quote its delimiter or use a known scalar binding.'
        : 'Interpreter input bytes are not available for inspection.',
    );
  }

  const source =
    language === 'python'
      ? pythonStdin(decoded, skipHeader && operand?.startsWith('/') === true)
      : decoded;

  return source === null
    ? blocked('Python stdin needs a verified source encoding.')
    : { kind: 'source', language, source, argv };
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

// Node, Bun, and tsx print or evaluate their next word. Python's `-c` is read by pythonOption.
const sourceFlag = (token: string): string | null => {
  if (['-e', '-p', '-pe', '--eval', '--print'].includes(token)) {
    return '';
  }

  return (
    ['--eval=', '--print=', '-e', '-p'].find(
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
  runtimeFamily(invocation.head) === 'deno' && invocation.words[index + 1]?.value === 'eval';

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
  index: number,
  language: CodeLanguage,
  state: ScanState,
): CodeInput | null => {
  const token = invocation.words[index]?.value ?? '';

  if (STDIN_ENTRIES.has(token)) {
    return standardInput(invocation, language, index, state.skipHeader);
  }

  if (token !== '--') {
    return token.startsWith('-') ? null : irrelevant;
  }

  const next = invocation.words[index + 1];

  if (next === undefined) {
    return state.testMode ? irrelevant : standardInput(invocation, language);
  }

  if (
    next.kind !== 'literal' &&
    !state.testMode &&
    invocation.redirects.some((r) => ['<<', '<<<'].includes(r.op))
  ) {
    return blocked('A computed script name may select standard input.');
  }

  return STDIN_ENTRIES.has(next.value)
    ? standardInput(invocation, language, index + 1, state.skipHeader)
    : irrelevant;
};

// A script operand that starts with a literal path character cannot become an option.
const hasLiteralOperandPrefix = (word: ShellWord): boolean => /^["']?[\w./~]/u.test(word.source);

interface ScanState {
  /** An unknown option was followed by a script path, which may be the option's own value. */
  ambiguous: boolean;
  commandMode: boolean;
  computed: boolean;
  paths: FlagPaths;
  startup: boolean;
  skipHeader?: boolean;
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

interface ScanResult {
  readonly skip: number;
  readonly input: CodeInput | null;
}

// An option missing from the interpreter's table may own the next word, so that word cannot be
// trusted as the script operand. It passes only when it names a source file, and the scan keeps
// looking for inline source behind it.
const unknownOption = (
  token: string,
  next: ShellWord | undefined,
  state: ScanState,
): ScanResult => {
  // The next word is a flag or the end, so nothing is hidden behind this option.
  if (token.includes('=') || next === undefined || next.value.startsWith('-')) {
    return { skip: 0, input: null };
  }

  if (next.kind === 'literal' && isScriptPath(next.value)) {
    state.ambiguous = true;

    return { skip: 1, input: null };
  }

  return {
    skip: 0,
    input: blocked(
      `Interpreter option ${token} is not one Tripwire knows, so inline code could hide behind its value. Use a documented option, write it as ${token}=value, or name the script file right after it.`,
    ),
  };
};

const INTERACTIVE_REASON =
  'Interactive mode keeps reading code from standard input after the program runs, and that input is not inspected.';

const scanPython = (invocation: CarrierInvocation, state: ScanState, index: number): ScanResult => {
  const args = invocation.words.slice(1);
  const token = args[index]?.value ?? '';
  const next = args[index + 1];
  const entry = entryResult(invocation, state, index, 'python');

  if (entry !== null) {
    return entry;
  }

  const option = pythonOption(token);

  if (option.kind === 'flags' && /^-[bBdEhIOPqsSuvVx?]*x/u.test(token)) {
    state.skipHeader = true;
  }

  if (option.kind === 'source') {
    const prefix = option.prefix === token ? '' : option.prefix;

    return { skip: 0, input: sourceInput(invocation, index, prefix, 'python', state.startup) };
  }

  if (option.kind === 'module') {
    return { skip: 0, input: irrelevant };
  }

  if (option.kind === 'interactive') {
    return { skip: 0, input: blocked(INTERACTIVE_REASON) };
  }

  return option.kind === 'flags'
    ? { skip: option.takesValue ? 1 : 0, input: null }
    : unknownOption(token, next, state);
};

const SUBCOMMANDS: Readonly<Partial<Record<RuntimeFamily, ReadonlySet<string>>>> = {
  bun: new Set([
    'run',
    'test',
    'check',
    'x',
    'repl',
    'exec',
    'install',
    'i',
    'add',
    'a',
    'remove',
    'rm',
    'update',
    'audit',
    'dedupe',
    'prune',
    'outdated',
    'link',
    'unlink',
    'publish',
    'patch',
    'pm',
    'info',
    'why',
    'build',
    'init',
    'create',
    'c',
    'upgrade',
  ]),
  node: new Set(['inspect']),
  tsx: new Set(['watch', 'repl']),
};

// A word that is neither an option nor a path: no slash, no extension, not a known subcommand.
const bareWord = (family: RuntimeFamily, token: string): boolean =>
  family !== 'bun' &&
  token !== '' &&
  !token.startsWith('-') &&
  !/[./~]/u.test(token) &&
  SUBCOMMANDS[family]?.has(token) !== true;

const OPTIONAL_VALUE = new Set(['--inspect', '--inspect-wait', '--inspect-brk']);

const STDIN_CONTEXT = 'Inline stdin source has unverified interpreter startup options.';

const entryResult = (
  invocation: CarrierInvocation,
  state: ScanState,
  index: number,
  language: CodeLanguage,
): ScanResult | null => {
  const entry = entryInput(invocation, index + 1, language, state);

  return entry === null
    ? null
    : { skip: 0, input: withContext(entry, state.startup, STDIN_CONTEXT) };
};

// `bun run` switches to script mode; `bun repl` reads code that is never shown to the inspector.
const bunSubcommand = (token: string, state: ScanState): ScanResult | null => {
  if (state.commandMode) {
    return null;
  }

  if (token === 'run') {
    state.commandMode = true;

    return { skip: 0, input: null };
  }

  return token === 'repl'
    ? { skip: 0, input: blocked('bun repl runs code from standard input, which is not inspected.') }
    : null;
};

// How many following words an option owns. A documented value flag owns the next word; Bun's
// inspector flags take an optional value, so a dash word after them is a flag. An unknown flag
// may own the next word, so it passes only before a script path.
const valueSkipFor = (
  family: RuntimeFamily,
  token: string,
  next: ShellWord | undefined,
  state: ScanState,
): ScanResult => {
  const option = token.split('=')[0] ?? '';

  if (token.includes('=')) {
    return { skip: 0, input: null };
  }

  const kind = optionKind(family, option);

  if (kind === 'value' || VALUE_OPTIONS.has(option)) {
    const optional = OPTIONAL_VALUE.has(option);

    state.ambiguous ||= optional && next?.kind === 'literal' && isScriptPath(next.value);

    return { skip: optional && next?.value.startsWith('-') === true ? 0 : 1, input: null };
  }

  return kind === 'unknown' ? unknownOption(token, next, state) : { skip: 0, input: null };
};

const scanLiteral = (
  invocation: CarrierInvocation,
  family: RuntimeFamily,
  state: ScanState,
  index: number,
): ScanResult => {
  if (family === 'python') {
    return scanPython(invocation, state, index);
  }

  const language = familyLanguage(family);
  const args = invocation.words.slice(1);
  const token = args[index]?.value ?? '';
  const next = args[index + 1];
  const prefix = sourceFlag(token);

  if (isInteractiveFlag(family, token)) {
    return { skip: 0, input: blocked(INTERACTIVE_REASON) };
  }

  state.testMode ||= token === '--test';

  if (prefix !== null) {
    return { skip: 0, input: sourceInput(invocation, index, prefix, language, state.startup) };
  }

  const subcommand = family === 'bun' ? bunSubcommand(token, state) : null;

  if (subcommand !== null) {
    return subcommand;
  }

  if (bareWord(family, token) && !state.commandMode) {
    // `node x -e ...`: a word with no path or extension may be the value of an option the table
    // does not know, so inline source after it is still read.
    state.ambiguous = true;

    return { skip: 0, input: null };
  }

  const entry = entryResult(invocation, state, index, language);

  if (entry !== null) {
    return entry;
  }

  const option = token.split('=')[0] ?? '';
  state.startup ||= STARTUP_OPTIONS.has(option) || (family === 'bun' && option === '-c');

  const owned = valueSkipFor(family, token, next, state);

  return owned.input === null ? scanFlag(token, next, family, state, owned.skip) : owned;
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
const denoFlagPaths = (words: readonly ShellWord[]): CodeInput => {
  let paths = noPaths;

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

const denoInput = (invocation: CarrierInvocation, depth: number): CodeInput => {
  const plan = denoPlan(invocation.words.slice(1));

  if (plan.kind === 'blocked') {
    return blocked(plan.reason);
  }

  if (plan.kind === 'eval' || plan.kind === 'repl-eval') {
    return sourceInput(invocation, plan.index, '', 'typescript', false);
  }

  if (plan.kind === 'stdin') {
    return standardInput(
      invocation,
      'typescript',
      invocation.words.findIndex((word) => word.value === '-'),
    );
  }

  // `deno x tsx -e code` runs a package binary the way npx does.
  const runner = plan.words.findIndex((word) => !word.value.startsWith('-'));

  return plan.words[runner]?.value === 'x'
    ? (hiddenInterpreter(invocation, plan.words.slice(runner), depth) ?? denoFlagPaths(plan.words))
    : denoFlagPaths(plan.words);
};

// Flags that finish without reading a program: help and version output, node's package script
// runner, and its option listings.
const NO_PROGRAM_FLAGS = new Set([
  '--help',
  '-h',
  '--version',
  '-V',
  '--test',
  '--run',
  '--v8-options',
  '--completion-bash',
]);

const directInput = (
  invocation: CarrierInvocation,
  family: RuntimeFamily,
  depth: number,
): CodeInput => {
  if (family === 'deno') {
    return denoInput(invocation, depth);
  }

  const language = familyLanguage(family);
  const args = invocation.words.slice(1);

  const state: ScanState = {
    ambiguous: false,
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
      const result = scanLiteral(invocation, family, state, index);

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
    state.ambiguous ||
    args.some(
      (word) =>
        NO_PROGRAM_FLAGS.has(word.value) ||
        word.value.startsWith('--run=') ||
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
  'pnpx',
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
  '--registry',
  '--userconfig',
  '--cache',
  '--node-options',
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
    bindings: invocation.bindings,
  };

  const input = interpreterInput(child, depth + 1);
  const head = commandName(child.head);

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

// Commands that take an interpreter name as plain data, not as a program to run. Any other
// program (a terminal multiplexer, a process supervisor, a task runner) may start it, so a
// command line that names an interpreter and then gives it inline source is inspected.
const DATA_COMMANDS = new Set([
  'echo',
  'printf',
  'which',
  'whereis',
  'type',
  'man',
  'help',
  'grep',
  'egrep',
  'fgrep',
  'rg',
  'ag',
  'fd',
  'ls',
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'wc',
  'sort',
  'uniq',
  'cut',
  'tr',
  'sed',
  'diff',
  'cmp',
  'stat',
  'file',
  'brew',
  'pip',
  'pip3',
  'apt',
  'apt-get',
  'cargo',
  'gem',
  'git',
  'gh',
  'open',
  'code',
  'vim',
  'nvim',
  'nano',
  'cd',
  'test',
  '[',
  'true',
  'false',
  'export',
  'alias',
  'unalias',
  'set',
  'unset',
  'read',
  'mkdir',
  'touch',
  'rm',
  'cp',
  'mv',
  'ln',
  'chmod',
  'chown',
  'trash',
  'kill',
  'pkill',
  'pgrep',
  'ps',
  'tree',
  'du',
  'df',
  'date',
  'jq',
  'yq',
  'xh',
  'curl',
  'wget',
  'tar',
  'zip',
  'unzip',
  'sleep',
  'wait',
  'jobs',
  'pwd',
  'lsof',
  'killall',
  'top',
  'htop',
  'pstree',
]);

// A launcher option the table does not know can own the next word, which would then look like the
// command. An interpreter that appears later in the command line, and runs inline source there,
// is inspected as well.
const hiddenInterpreter = (
  invocation: CarrierInvocation,
  words: readonly ShellWord[],
  depth: number,
): CodeInput | null => {
  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];

    if (word?.kind === 'literal' && runtimeFamily(word.value) !== null) {
      const input = forwardedInput(invocation, words.slice(index), depth);

      if (input.kind === 'source') {
        return input;
      }
    }
  }

  return null;
};

// `npm exec tsx -- -e code` hands `-e code` to tsx: the `--` belongs to npm.
const withoutExecSeparator = (words: readonly ShellWord[]): readonly ShellWord[] =>
  words[1]?.value === '--' ? [...words.slice(0, 1), ...words.slice(2)] : words;

const packageShellCall = (source: ShellWord | undefined, unsafeContext: boolean): CodeInput =>
  source?.kind === 'literal'
    ? withContext(
        { kind: 'command', command: source.value, requiresContext: true },
        unsafeContext,
        'Package shell source has an unverified execution context.',
      )
    : blocked('Package shell source is unresolved.');

const packageInput = (invocation: CarrierInvocation, depth: number): CodeInput => {
  const launcher = commandName(invocation.head);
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
        return packageShellCall(invocation.words[index + 1], unsafeContext);
      }

      const option = word.value.split('=')[0] ?? '';
      unsafeContext ||= ['--dir', '-C', '--prefix', '--cwd'].includes(option);

      if (LAUNCHER_VALUES.has(option) && !word.value.includes('=')) {
        index += 1;
      }
    }
  }

  const words = withoutExecSeparator(invocation.words.slice(index));

  if (words.length === 0) {
    return irrelevant;
  }

  return withContext(
    shellMode ? packageShellInput(words) : forwardedInput(invocation, words, depth),
    unsafeContext,
    'Forwarded inline source or command has an unverified package working directory.',
  );
};

const interpreterInput = (invocation: CarrierInvocation, depth = 0): CodeInput => {
  if (depth > 8) {
    return blocked('Interpreter wrapper depth exceeded.');
  }

  const name = commandName(invocation.head);
  const family = runtimeFamily(invocation.head);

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

  if (family !== null) {
    return directInput(invocation, family, depth);
  }

  // Launchers the shell layer already unwraps are inspected there; any other program might start
  // an interpreter itself.
  return DATA_COMMANDS.has(name) || isKnownLauncher(invocation.head)
    ? irrelevant
    : (hiddenInterpreter(invocation, invocation.words, depth) ?? irrelevant);
};

export { interpreterInput, interpreterLanguage };
