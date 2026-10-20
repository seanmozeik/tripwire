import type { ShellInvocation, ShellWord } from '../../lib/bash';
import type { GitInvocation } from './context';

// `git commit-tree` writes one object and prints its hash. `git update-ref` and `git branch` move
// one ref. A computed word is acceptable when it can only be an object name that a read-only Git
// command printed, and only in a position that holds a value: the new tip of a ref, never the name
// of the ref. Ref names stay literal, so protected-branch checks see them.

const SUBSTITUTION_END = String.raw`\s*(?:\)|\x60)`;

// `git rev-parse` and `git write-tree` take plain revision words.
const REVISION_SUBSTITUTION = new RegExp(
  String.raw`^"?(?:\$\(|\x60)\s*git\s+(?:rev-parse|write-tree|merge-base)(?:\s+[\w./@^~{}+:-]+)*${SUBSTITUTION_END}"?$`,
  'u',
);

// `git commit-tree` may carry a quoted message. Command separators, redirects, and nested
// substitutions stay out.
const COMMIT_TREE_SUBSTITUTION = new RegExp(
  String.raw`^"?(?:\$\(|\x60)\s*git\s+commit-tree\s[^;&|<>$\x60()]*${SUBSTITUTION_END}"?$`,
  'u',
);

const isObjectNameSource = (source: string): boolean =>
  REVISION_SUBSTITUTION.test(source) || COMMIT_TREE_SUBSTITUTION.test(source);

const VARIABLE_REFERENCE = /^"?\$(?:\{(?<braced>[A-Za-z_]\w*)\}|(?<bare>[A-Za-z_]\w*))"?$/u;

// A word computed from one substitution, or from a variable assigned from one in this command.
const isObjectNameWord = (invocation: ShellInvocation, word: ShellWord): boolean => {
  if (word.kind !== 'dynamic') {
    return true;
  }

  if (isObjectNameSource(word.source)) {
    return true;
  }

  const match = VARIABLE_REFERENCE.exec(word.source);
  const name = match?.groups?.['braced'] ?? match?.groups?.['bare'];
  const binding = invocation.bindings.get(name ?? '');

  return (
    binding?.kind === 'dynamic' && isObjectNameSource(binding.source.replace(/^[A-Za-z_]\w*=/u, ''))
  );
};

const UPDATE_REF_FLAGS: ReadonlySet<string> = new Set(['--no-deref', '--create-reflog']);

const BRANCH_FLAGS: ReadonlySet<string> = new Set([
  '-f',
  '--force',
  '-q',
  '--quiet',
  '--no-track',
  '--track',
  '--create-reflog',
]);

// True when every computed word of the command is an object name in a value position.
const computedValuesAreGuarded = (seg: ShellInvocation, inv: GitInvocation): boolean => {
  if (seg.words.slice(0, inv.subcommandIndex + 1).some((word) => word.kind === 'dynamic')) {
    return false;
  }

  if (inv.subcommand === 'commit-tree') {
    return true;
  }

  if (inv.subcommand !== 'update-ref' && inv.subcommand !== 'branch') {
    return false;
  }

  const allowedFlags = inv.subcommand === 'branch' ? BRANCH_FLAGS : UPDATE_REF_FLAGS;
  const words = seg.words.slice(inv.subcommandIndex + 1);
  let position = 0;

  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];

    if (word === undefined) {
      break;
    }

    if (word.kind === 'dynamic') {
      if (position === 0 || !isObjectNameWord(seg, word)) {
        return false;
      }

      position += 1;
    } else if (inv.subcommand === 'update-ref' && word.value === '-m') {
      // The reflog message is data, but it must be literal.
      if (words[index + 1]?.kind !== 'literal') {
        return false;
      }

      index += 1;
    } else if (word.value.startsWith('-')) {
      if (!allowedFlags.has(word.value)) {
        return false;
      }
    } else {
      position += 1;
    }
  }

  return true;
};

export { computedValuesAreGuarded };
