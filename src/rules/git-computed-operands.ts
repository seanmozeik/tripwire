import type { ShellInvocation } from '../lib/bash';

// `git add` and `git mv` only stage or rename paths; neither can discard work.
// A computed operand is acceptable when it cannot be read as an option or as a
// Different subcommand: every word up to the subcommand is literal and every
// Computed word follows a literal `--`. Unguarded `$(cat <literal file>)` is
// Accepted for `git add` because the operand source is a fixed pathspec list.

const PATHSPEC_SUBCOMMANDS: ReadonlySet<string> = new Set(['add', 'mv']);

const LITERAL_CAT_SUBSTITUTION =
  /^"?\$\(\s*cat\s+(?:--\s+)?[A-Za-z0-9_@%+,:=./][A-Za-z0-9_@%+,:=./-]*\s*\)"?$/u;

const computedPathspecsAreGuarded = (
  seg: ShellInvocation,
  subcommand: string,
  subcommandIndex: number,
): boolean => {
  if (
    !PATHSPEC_SUBCOMMANDS.has(subcommand) ||
    seg.words.slice(0, subcommandIndex + 1).some((word) => word.kind === 'dynamic')
  ) {
    return false;
  }

  let separated = false;

  for (const word of seg.words.slice(subcommandIndex + 1)) {
    if (word.kind !== 'dynamic') {
      separated ||= word.value === '--';
    } else if (
      !separated &&
      !(subcommand === 'add' && LITERAL_CAT_SUBSTITUTION.test(word.source))
    ) {
      return false;
    }
  }

  return true;
};

const GUARD_HINT =
  'For `git add` and `git mv`, put a literal `--` before computed paths (`git add -- $(cat list)`), keep the subcommand and flags literal, or assign the path to a variable with a literal value.';

export { computedPathspecsAreGuarded, GUARD_HINT };
