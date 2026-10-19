import type { ShellWord } from './types';

type BuildToolAction =
  | { readonly kind: 'unresolved'; readonly message: string }
  | { readonly kind: 'command'; readonly words: readonly ShellWord[] };

const MAKE_HEADS: ReadonlySet<string> = new Set(['make', 'gmake', 'gnumake']);
const INLINE_FILE = /^(?:-|\/dev\/stdin|\/dev\/fd\/\d+)$/u;
const MAKE_FILE_OPTIONS = ['-f', '--file', '--makefile'] as const;
const MAKE_EVAL = /^(?:-[BdeiknpqrsStwv]*E|--eval(?:=|$))/u;

const inlineMakefile = (word: ShellWord): boolean =>
  word.kind === 'literal' ? INLINE_FILE.test(word.value) : word.source.startsWith('<(');

const makeFileOperand = (words: readonly ShellWord[], index: number): ShellWord | undefined => {
  const word = words[index];

  if (word === undefined) {
    return undefined;
  }

  for (const option of MAKE_FILE_OPTIONS) {
    if (word.value === option) {
      return words[index + 1];
    }

    if (word.value.startsWith(`${option}=`) || (option === '-f' && word.value.startsWith('-f'))) {
      const attached = word.value.slice(option === '-f' ? 2 : option.length + 1);

      return { ...word, source: attached, value: attached };
    }
  }

  return undefined;
};

const inspectMake = (words: readonly ShellWord[]): BuildToolAction | null => {
  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];

    if (word !== undefined && MAKE_EVAL.test(word.value)) {
      return {
        kind: 'unresolved',
        message: 'make --eval reads makefile text that Tripwire cannot inspect.',
      };
    }

    const file = makeFileOperand(words, index);

    if (file !== undefined && inlineMakefile(file)) {
      return {
        kind: 'unresolved',
        message:
          'make reads a makefile from stdin or a process substitution that Tripwire cannot inspect.',
      };
    }
  }

  return null;
};

const JUST_FILE_OPTIONS = ['-f', '--justfile'] as const;

const inspectJust = (words: readonly ShellWord[]): BuildToolAction | null => {
  const commandIndex = words.findIndex(
    (word, index) => index > 0 && (word.value === '-c' || word.value === '--command'),
  );

  if (commandIndex !== -1) {
    return { kind: 'command', words: words.slice(commandIndex + 1) };
  }

  const inline = words.some((word, index) => {
    const file = words[index + 1];

    return (
      index > 0 &&
      JUST_FILE_OPTIONS.some((option) => word.value === option) &&
      file !== undefined &&
      inlineMakefile(file)
    );
  });

  return inline
    ? {
        kind: 'unresolved',
        message:
          'just reads a justfile from stdin or a process substitution that Tripwire cannot inspect.',
      }
    : null;
};

/** Checks make and just options that carry inline program text. Recipe files stay uninspected. */
const inspectBuildTool = (head: string, words: readonly ShellWord[]): BuildToolAction | null => {
  if (MAKE_HEADS.has(head)) {
    return inspectMake(words);
  }

  return head === 'just' ? inspectJust(words) : null;
};

export { inspectBuildTool };

export type { BuildToolAction };
