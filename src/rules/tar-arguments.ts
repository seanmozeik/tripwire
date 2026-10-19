import type { ShellWord } from '../lib/bash';

// Reads the options of a `tar` command line that decide what it archives: create mode, the archive
// file, the `-C` directory, and the source operands. Computed words are skipped.

interface TarSource {
  readonly value: string;
  readonly directory: string | null;
}

interface TarArguments {
  create: boolean;
  archive: string | null;
  directory: string | null;
  readonly sources: TarSource[];
}

const VALUE_LETTERS: ReadonlySet<string> = new Set(['f', 'C', 'T', 'X', 'I']);

const valueLetters = (cluster: string): string[] =>
  cluster.split('').filter((letter) => VALUE_LETTERS.has(letter));

const takeValue = (state: TarArguments, letter: string, value: string): void => {
  if (letter === 'f') {
    state.archive = value;
  } else if (letter === 'C') {
    state.directory = value;
  }
};

// Returns the value letters a long option still waits for.
const applyLongOption = (state: TarArguments, option: string): string[] => {
  const [name = '', attached] = option.split('=', 2);
  const letter = { '--file': 'f', '--directory': 'C', '--files-from': 'T' }[name];

  state.create ||= name === '--create';

  if (letter === undefined) {
    return [];
  }

  if (attached === undefined) {
    return [letter];
  }

  takeValue(state, letter, attached);

  return [];
};

const parseTarArguments = (words: readonly ShellWord[]): TarArguments => {
  const state: TarArguments = { create: false, archive: null, directory: null, sources: [] };
  let options = true;
  let first = true;
  let pending: string[] = [];

  for (const word of words) {
    const [waiting, ...rest] = pending;
    const { value } = word;

    if (word.kind !== 'literal') {
      // A computed word may be the value of a pending option.
      pending = rest;
    } else if (waiting !== undefined) {
      takeValue(state, waiting, value);
      pending = rest;
    } else if (options && value === '--') {
      options = false;
    } else if (options && value.startsWith('--')) {
      pending = applyLongOption(state, value);
    } else if (options && value.startsWith('-') && value.length > 1) {
      state.create ||= value.includes('c');
      pending = valueLetters(value.slice(1));
    } else if (first && options && /^[A-Za-z]+$/u.test(value)) {
      // Old-style bundled flags: `tar czf archive.tgz dir`.
      state.create ||= value.includes('c');
      pending = valueLetters(value);
    } else {
      state.sources.push({ value, directory: state.directory });
    }

    first = false;
  }

  return state;
};

export { parseTarArguments };

export type { TarArguments, TarSource };
