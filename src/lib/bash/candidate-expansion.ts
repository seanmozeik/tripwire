import type { ShellInvocation, ShellWord } from './types';

// A word that stays dynamic only because its variable holds one of a few known values has a list
// of `candidates`. A rule that reads literal operands can judge each variant of the command
// instead of refusing the computed word. The variants are the cross product of the candidate
// lists; a command with more than MAX_VARIANTS stays unexpanded.

const MAX_VARIANTS = 32;

const literalVariant = (word: ShellWord, value: string): ShellWord => ({
  source: word.source,
  value,
  kind: 'literal',
  range: word.range,
  quoted: true,
});

const withWords = (seg: ShellInvocation, words: readonly ShellWord[]): ShellInvocation => {
  const tokens = words.map((word) => word.value);

  return {
    ...seg,
    words,
    tokens,
    flags: tokens.slice(1).filter((token) => token.startsWith('-') && token !== '-'),
    args: tokens.slice(1).filter((token) => !token.startsWith('-') || token === '-'),
  };
};

/**
 * Every literal variant of the command, or null when no word carries candidates or the product is
 * too large. An empty candidate removes the word: an unset variable in a quoted word still passes
 * an empty argument, and one in an unquoted word passes none, so the variant keeps an empty
 * literal only when the word was quoted.
 */
const expandCandidates = (seg: ShellInvocation): readonly ShellInvocation[] | null => {
  const computed = seg.words.filter(
    (word, index) => index > 0 && word.kind === 'dynamic' && word.candidates !== undefined,
  );

  // A pattern stands for files that the analysis did not list, so it is never a literal operand.
  if (
    computed.length === 0 ||
    computed.some((word) => word.candidates?.some((value) => /[*?[]/u.test(value)) === true)
  ) {
    return null;
  }

  const total = computed.reduce((count, word) => count * (word.candidates?.length ?? 1), 1);

  if (
    total > MAX_VARIANTS ||
    seg.words.some((word, index) => index === 0 && word.kind !== 'literal')
  ) {
    return null;
  }

  let variants: ShellWord[][] = [[]];

  for (const word of seg.words) {
    const values = word.kind === 'dynamic' ? word.candidates : undefined;
    const next: ShellWord[][] = [];

    for (const variant of variants) {
      for (const value of values ?? [null]) {
        if (value === null) {
          next.push([...variant, word]);
        } else if (value === '' && !word.quoted) {
          next.push(variant);
        } else {
          next.push([...variant, literalVariant(word, value)]);
        }
      }
    }

    variants = next;
  }

  return variants.map((words) => withWords(seg, words));
};

export { expandCandidates };
