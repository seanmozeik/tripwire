import type { ShellWord } from '../../bash';

// Interpreter flags whose value names a file the runtime writes. The value is checked as a write
// target, and a computed value stays denied because the target cannot be verified.
const WRITE_FLAG =
  /^--(?:[\w-]*-prof-(?:dir|name)|trace-event-file-pattern|redirect-warnings|report-(?:filename|directory|dir)|tls-keylog|snapshot-blob|diagnostic-dir|test-reporter-destination|watch-path|title|localstorage-file|logfile|trace-ignition-dispatches-output-file|trace-turbo-(?:path|file-prefix|cfg-file)|turbo-profiling-output|dump-builtins-hashes-to-file|dump-wasm-module-path|heap-snapshot-path|perf-(?:basic-)?prof-path|redirect-code-traces-to|bench-reporter-destination)$/u;

// Flags that take an optional directory or file only in the `--flag=value` form.
const INLINE_WRITE_FLAG = /^--(?:coverage|lock|junit-path)$/u;

// Flags that make the runtime build an artifact from the project, which has no safe value.
const DENIED_FLAG = /^--(?:build-snapshot(?:-config)?|experimental-sea-config)$/u;

// Flags that name code or configuration the runtime loads before the program runs.
const CODE_FLAG = new Set([
  '--require',
  '-r',
  '--import',
  '--loader',
  '--experimental-loader',
  '--preload',
  '--env-file',
  '--env-file-if-exists',
]);

// Loaded configuration that only matters for inline source. Computed values are not blocked here
// because the inline-source check already refuses these flags.
const CONFIG_FLAG = new Set(['--config', '--tsconfig-override']);

const SPECIAL_DESTINATIONS = new Set(['stdout', 'stderr']);

interface FlagPaths {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
}

interface FlagVerdict {
  /** Extra words consumed after the flag. */
  readonly skip: number;
  readonly paths: FlagPaths;
  readonly blocked: string | null;
}

const noPaths: FlagPaths = { reads: [], writes: [] };

const takesValue = (option: string, name: string): boolean =>
  WRITE_FLAG.test(option) ||
  CODE_FLAG.has(option) ||
  CONFIG_FLAG.has(option) ||
  (name === 'bun' && option === '-c');

// Judge one literal flag. The value is the `--flag=value` text or the next word.
const flagVerdict = (token: string, next: ShellWord | undefined, name: string): FlagVerdict => {
  const equals = token.indexOf('=');
  const option = equals === -1 ? token : token.slice(0, equals);

  if (DENIED_FLAG.test(option)) {
    return {
      skip: 0,
      paths: noPaths,
      blocked: `Interpreter flag ${option} builds an artifact and is not inspected.`,
    };
  }

  if (equals !== -1 && INLINE_WRITE_FLAG.test(option)) {
    return { skip: 0, paths: { reads: [], writes: [token.slice(equals + 1)] }, blocked: null };
  }

  if (!takesValue(option, name)) {
    return { skip: 0, paths: noPaths, blocked: null };
  }

  const inline = equals === -1 ? undefined : token.slice(equals + 1);
  const skip = inline === undefined ? 1 : 0;

  if (
    inline === undefined &&
    next?.kind !== 'literal' &&
    !CONFIG_FLAG.has(option) &&
    option !== '-c'
  ) {
    return {
      skip,
      paths: noPaths,
      blocked: `Interpreter flag ${option} has a computed value, so the file it names is not verified.`,
    };
  }

  const value = inline ?? next?.value ?? '';

  if (WRITE_FLAG.test(option) && !SPECIAL_DESTINATIONS.has(value) && value !== '') {
    return { skip, paths: { reads: [], writes: [value] }, blocked: null };
  }

  return { skip, paths: noPaths, blocked: null };
};

const mergePaths = (left: FlagPaths, right: FlagPaths): FlagPaths => ({
  reads: [...left.reads, ...right.reads],
  writes: [...left.writes, ...right.writes],
});

// A computed word that starts with a dash can become any flag, including a code or output flag.
const computedFlag = (word: ShellWord): boolean => /^["']?-/u.test(word.source);

export { computedFlag, flagVerdict, mergePaths, noPaths, type FlagPaths };
