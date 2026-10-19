import { joinShellWords } from './shell-options';
import type { ShellWord } from './types';

type ParallelProgram =
  | { readonly kind: 'sources'; readonly sources: readonly ShellWord[] }
  | { readonly kind: 'unresolved'; readonly message: string };

const SHORT_VALUES = new Set(['j', 'n', 'N', 'L', 'l', 'S', 'a', 'd', 'C', 'I', 'E', 's', 'P']);

const SHORT_FLAGS = new Set([
  'k',
  'm',
  'X',
  'x',
  'q',
  'u',
  'v',
  't',
  'p',
  '0',
  'f',
  'g',
  'h',
  'z',
  'r',
]);

const LONG_VALUES: ReadonlySet<string> = new Set([
  '--jobs',
  '--max-procs',
  '--max-args',
  '--max-replace-args',
  '--max-lines',
  '--sshlogin',
  '--sshloginfile',
  '--slf',
  '--arg-file',
  '--arg-file-sep',
  '--arg-sep',
  '--delimiter',
  '--colsep',
  '--results',
  '--res',
  '--joblog',
  '--retries',
  '--timeout',
  '--delay',
  '--load',
  '--memfree',
  '--memsuspend',
  '--header',
  '--tagstring',
  '--env',
  '--workdir',
  '--wd',
  '--halt',
  '--halt-on-error',
  '--tmpdir',
  '--block',
  '--block-size',
  '--recstart',
  '--recend',
  '--rpl',
]);

const LONG_FLAGS: ReadonlySet<string> = new Set([
  '--plus',
  '--shuf',
  '--keep-order',
  '--group',
  '--ungroup',
  '--line-buffer',
  '--tag',
  '--dry-run',
  '--bar',
  '--eta',
  '--progress',
  '--null',
  '--pipe',
  '--pipepart',
  '--link',
  '--xargs',
  '--quote',
  '--verbose',
  '--shell-quote',
  '--no-notice',
  '--will-cite',
  '--citation',
  '--semaphore',
  '--fg',
  '--bg',
  '--nonall',
  '--onall',
  '--files',
  '--no-run-if-empty',
  '--round-robin',
  '--use-cores-instead-of-threads',
  '--use-sockets-instead-of-threads',
]);

const SEPARATORS = new Set([':::', '::::', ':::+', '::::+']);

const unresolved = (message: string): ParallelProgram => ({ kind: 'unresolved', message });

/** Steps over one option. Returns the next index, or null when the option is not modelled. */
const stepOption = (words: readonly ShellWord[], index: number): number | null => {
  const value = words[index]?.value ?? '';

  if (value.startsWith('--')) {
    const name = value.split('=')[0] ?? '';

    if (LONG_VALUES.has(name)) {
      return value.includes('=') ? index + 1 : index + 2;
    }

    return LONG_FLAGS.has(name) ? index + 1 : null;
  }

  const flags = Array.from(value.slice(1));

  for (const [position, flag] of flags.entries()) {
    if (SHORT_VALUES.has(flag)) {
      return position === flags.length - 1 ? index + 2 : index + 1;
    }

    if (!SHORT_FLAGS.has(flag)) {
      return null;
    }
  }

  return index + 1;
};

/**
 * GNU parallel joins its command words into one shell command line. Without a command it
 * runs each `:::` argument as a command line instead.
 */
const parseParallel = (words: readonly ShellWord[]): ParallelProgram => {
  let index = 1;

  while (index < words.length) {
    const word = words[index];

    if (word?.kind !== 'literal') {
      return unresolved('A parallel option or command word is computed at runtime.');
    }

    if (SEPARATORS.has(word.value) || !word.value.startsWith('-') || word.value === '-') {
      break;
    }

    if (word.value === '--') {
      index += 1;

      break;
    }

    const next = stepOption(words, index);

    if (next === null) {
      return unresolved(`Tripwire cannot resolve the parallel option ${word.value}.`);
    }

    index = next;
  }

  const rest = words.slice(index);
  const separator = rest.findIndex((word) => SEPARATORS.has(word.value) && word.kind === 'literal');
  const command = separator === -1 ? rest : rest.slice(0, separator);

  if (command.some((word) => word.kind !== 'literal')) {
    return unresolved('A parallel command word is computed at runtime.');
  }

  if (command.length > 0) {
    const source = joinShellWords(command);

    return source === undefined
      ? unresolved('parallel has no command.')
      : { kind: 'sources', sources: [source] };
  }

  if (separator === -1) {
    return unresolved('parallel runs command lines read from input that Tripwire cannot inspect.');
  }

  const marker = rest[separator]?.value ?? '';
  const inputs = rest.slice(separator + 1);

  if (marker.startsWith('::::') || inputs.some((word) => word.kind !== 'literal')) {
    return unresolved('parallel runs command lines read from input that Tripwire cannot inspect.');
  }

  return { kind: 'sources', sources: inputs.filter((word) => !SEPARATORS.has(word.value)) };
};

export { parseParallel };

export type { ParallelProgram };
