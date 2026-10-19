// Git accepts a unique prefix of a long option, so `--upl` names
// `--upload-pack`. Matching stays literal and strict: a name of at least four
// letters that is a prefix of the option counts as the option. An ambiguous
// prefix makes Git fail, so the extra match costs nothing.
const MIN_PREFIX = 5;

const isLongOption = (argument: string, option: string): boolean => {
  if (!argument.startsWith('--')) {
    return false;
  }

  const name = argument.split('=')[0] ?? '';

  return name.length >= MIN_PREFIX && `--${option}`.startsWith(name);
};

const hasLongOption = (args: readonly string[], ...options: readonly string[]): boolean =>
  args.some((argument) => options.some((option) => isLongOption(argument, option)));

// Exact long option names, for commands where a shorter spelling is a different
// option (`git config --get` against `--get-regexp`).
const hasExactOption = (args: readonly string[], ...names: readonly string[]): boolean => {
  const wanted = new Set(names);

  return args.some((argument) => wanted.has(argument.split('=')[0] ?? ''));
};

// Arguments before a bare `--`; later words name paths.
const optionArguments = (args: readonly string[]): readonly string[] => {
  const end = args.indexOf('--');

  return end === -1 ? args : args.slice(0, end);
};

// A bundled short option cluster such as `-pf` carries the letter. Letters in
// `valueLetters` take the rest of the cluster as a value, so scanning stops there.
const hasShortOption = (args: readonly string[], letters: string, valueLetters = ''): boolean =>
  args.some((argument) => {
    if (!/^-[^-]/u.test(argument)) {
      return false;
    }

    for (const letter of argument.slice(1)) {
      if (letters.includes(letter)) {
        return true;
      }

      if (valueLetters.includes(letter)) {
        return false;
      }
    }

    return false;
  });

export { hasExactOption, hasLongOption, hasShortOption, isLongOption, optionArguments };
