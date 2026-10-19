import type { ShellWord } from '../../lib/bash';

// Splits a command line into operands and options. Option values are not operands: a short
// letter in `valueShort` takes the next word when it ends a cluster, and a long name in
// `valueLong` takes the next word when it has no `=`. `--` ends option parsing.

interface OperandOptions {
  readonly valueShort?: string;
  readonly valueLong?: readonly string[];
}

const isOptionWord = (value: string): boolean => value.startsWith('-') && value !== '-';

const takesNextWord = (value: string, options: OperandOptions): boolean => {
  if (value.startsWith('--')) {
    return !value.includes('=') && (options.valueLong?.includes(value) ?? false);
  }

  const letter = letterIndex(value, options.valueShort ?? '');

  return letter !== -1 && letter === value.length - 2;
};

// Index of the first option letter after the dash that is one of `letters`, or -1.
const letterIndex = (cluster: string, letters: string): number => {
  for (let index = 1; index < cluster.length; index += 1) {
    if (letters.includes(cluster.charAt(index))) {
      return index - 1;
    }
  }

  return -1;
};

const operandWords = (words: readonly ShellWord[], options: OperandOptions = {}): ShellWord[] => {
  const operands: ShellWord[] = [];
  let parsing = true;
  let skip = false;

  for (const word of words) {
    if (skip) {
      skip = false;
    } else if (parsing && word.value === '--') {
      parsing = false;
    } else if (parsing && isOptionWord(word.value)) {
      skip = takesNextWord(word.value, options);
    } else {
      operands.push(word);
    }
  }

  return operands;
};

/** Values of an option given as `-x VALUE`, `-xVALUE`, `--name VALUE`, or `--name=VALUE`. */
const optionValues = (
  words: readonly ShellWord[],
  shortLetters: string,
  longNames: readonly string[],
): ShellWord[] => {
  const values: ShellWord[] = [];

  for (const [index, word] of words.entries()) {
    const { value } = word;
    const next = words[index + 1];
    const long = longNames.find((name) => value === name || value.startsWith(`${name}=`));

    if (long !== undefined) {
      if (value === long && next !== undefined) {
        values.push(next);
      } else if (value !== long) {
        values.push({ ...word, value: value.slice(long.length + 1), source: value });
      }
    } else if (isOptionWord(value) && !value.startsWith('--')) {
      const letter = letterIndex(value, shortLetters);

      if (letter !== -1) {
        const attached = value.slice(letter + 2);

        if (attached !== '') {
          values.push({ ...word, value: attached, source: value });
        } else if (next !== undefined && letter === value.length - 2) {
          values.push(next);
        }
      }
    }
  }

  return values;
};

/** True when a short-option cluster before `--` contains any of the letters. */
const hasShortOption = (words: readonly ShellWord[], letters: string): boolean => {
  for (const word of words) {
    if (word.value === '--') {
      return false;
    }

    if (
      isOptionWord(word.value) &&
      !word.value.startsWith('--') &&
      letterIndex(word.value, letters) !== -1
    ) {
      return true;
    }
  }

  return false;
};

const hasLongOption = (words: readonly ShellWord[], names: readonly string[]): boolean =>
  words.some((word) =>
    names.some((name) => word.value === name || word.value.startsWith(`${name}=`)),
  );

export { hasLongOption, hasShortOption, isOptionWord, operandWords, optionValues };

export type { OperandOptions };
