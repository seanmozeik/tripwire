import type { ShellWord } from './types';

type ShellArguments =
  | { readonly kind: 'command'; readonly source: ShellWord }
  | { readonly kind: 'script' }
  | { readonly kind: 'stdin' }
  | { readonly kind: 'unresolved' };

const STDIN_OPERANDS: ReadonlySet<string> = new Set(['/dev/stdin', '/dev/fd/0']);
const SHELL_LONG_VALUES: ReadonlySet<string> = new Set(['--rcfile', '--init-file']);

interface ShellScan {
  commandFlag: boolean;
  stdinFlag: boolean;
  index: number;
}

/** Consumes one `-abc` or `+abc` bundle. `-o` and `-O` take the next word as their value. */
const scanShellBundle = (scan: ShellScan, value: string): void => {
  for (const flag of value.slice(1)) {
    if (flag === 'c') {
      scan.commandFlag = true;
    } else if (flag === 's') {
      scan.stdinFlag = true;
    } else if (flag === 'o' || flag === 'O') {
      scan.index += 1;
    }
  }
};

const classifyOperand = (scan: ShellScan, operand?: ShellWord): ShellArguments => {
  if (scan.commandFlag) {
    return operand === undefined ? { kind: 'unresolved' } : { kind: 'command', source: operand };
  }

  if (scan.stdinFlag || operand === undefined) {
    return { kind: 'stdin' };
  }

  if (operand.kind !== 'literal') {
    return { kind: 'unresolved' };
  }

  return STDIN_OPERANDS.has(operand.value) ? { kind: 'stdin' } : { kind: 'script' };
};

/**
 * Classifies the arguments of a POSIX shell command. Option parsing stops at the first operand.
 * With `-c` that operand is the program text; otherwise it names a script file.
 */
const parseShellArguments = (words: readonly ShellWord[]): ShellArguments => {
  const scan: ShellScan = { commandFlag: false, stdinFlag: false, index: 1 };

  for (; scan.index < words.length; scan.index += 1) {
    const word = words[scan.index];

    if (word?.kind !== 'literal') {
      return classifyOperand(scan, word);
    }

    const { value } = word;

    if (value === '--' || value === '-') {
      return classifyOperand(scan, words[scan.index + 1]);
    }

    if (SHELL_LONG_VALUES.has(value)) {
      scan.index += 1;
    } else if (value.startsWith('--')) {
      // Long options without a value, such as --login and --norc.
    } else if ((value.startsWith('-') || value.startsWith('+')) && value.length > 1) {
      scanShellBundle(scan, value);
    } else {
      return classifyOperand(scan, word);
    }
  }

  return classifyOperand(scan);
};

/** Joins words into one literal shell program, as watch and parallel do. */
const joinShellWords = (words: readonly ShellWord[]): ShellWord | undefined => {
  const [first] = words;
  const last = words.at(-1);

  if (first === undefined || last === undefined) {
    return undefined;
  }

  const text = words.map((word) => word.value).join(' ');

  return {
    source: text,
    value: text,
    kind: 'literal',
    range: { start: first.range.start, end: last.range.end },
    quoted: true,
  };
};

interface GetoptCommand {
  readonly short: string;
  readonly long: readonly string[];
}

const matchGetoptCommand = (
  words: readonly ShellWord[],
  index: number,
  option: GetoptCommand,
): ShellWord | null | undefined => {
  const word = words[index];

  if (word?.kind !== 'literal') {
    return undefined;
  }

  const long = option.long.find((name) => word.value === name || word.value.startsWith(`${name}=`));

  if (long !== undefined) {
    if (word.value === long) {
      return words[index + 1] ?? null;
    }

    const attached = word.value.slice(long.length + 1);

    return { ...word, source: attached, value: attached };
  }

  const position =
    word.value.startsWith('-') && !word.value.startsWith('--')
      ? word.value.indexOf(option.short, 1)
      : -1;

  if (position === -1) {
    return undefined;
  }

  const attached = word.value.slice(position + 1);

  return attached === ''
    ? (words[index + 1] ?? null)
    : { ...word, source: attached, value: attached };
};

/**
 * Finds a getopt-style command option (`-c cmd`, `-lc cmd`, `-ccmd`, `--command cmd`,
 * `--command=cmd`) and returns the word that carries the command text.
 */
const getoptCommandWord = (
  words: readonly ShellWord[],
  option: GetoptCommand,
  start = 1,
): ShellWord | null => {
  for (let index = start; index < words.length; index += 1) {
    const found = matchGetoptCommand(words, index, option);

    if (found !== undefined) {
      return found;
    }
  }

  return null;
};

interface PrefixOptions {
  readonly valueShort: ReadonlySet<string>;
  readonly valueLong: ReadonlySet<string>;
  readonly shellShort: ReadonlySet<string>;
  readonly shellLong: ReadonlySet<string>;
  readonly assignments: boolean;
}

interface PrefixResult {
  readonly start: number;
  readonly shell: boolean;
}

/** Parses sudo-like options. `shell` is true when the command text runs through a shell. */
const parsePrefixOptions = (words: readonly ShellWord[], options: PrefixOptions): PrefixResult => {
  let index = 1;
  let shell = false;

  while (index < words.length) {
    const value = words[index]?.value ?? '';

    if (value === '--') {
      index += 1;

      break;
    }

    if (value.startsWith('--')) {
      const name = value.split('=')[0] ?? '';
      shell ||= options.shellLong.has(name);
      index += options.valueLong.has(name) && !value.includes('=') ? 2 : 1;
    } else if (value.startsWith('-') && value !== '-') {
      const flags = Array.from(value.slice(1));
      let consumed = 1;

      for (const [position, flag] of flags.entries()) {
        shell ||= options.shellShort.has(flag);

        if (options.valueShort.has(flag)) {
          consumed = position === flags.length - 1 ? 2 : 1;

          break;
        }
      }

      index += consumed;
    } else {
      break;
    }
  }

  while (options.assignments && /^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[index]?.value ?? '')) {
    index += 1;
  }

  return { start: index, shell };
};

export { getoptCommandWord, joinShellWords, parsePrefixOptions, parseShellArguments };

export type { PrefixOptions, PrefixResult, ShellArguments };
