import type { ShellInvocation } from '../../lib/bash';
import type { Decision } from '../../lib/decision';
import { chmodDenial, chmodTargets, isHomeOrAncestor, modeDecision } from '../chmod-policy';
import { checkShellWritePath } from '../shell-write';
import { inWriteScope } from '../write-scope';
import { writeWords } from './operands-write';
import { hasLongOption, hasShortOption, optionValues } from './option-words';

// Ownership, flag, attribute, ACL, and mask changes. A change inside the project or a temporary
// directory is ordinary work. A recursive change, a change to a protected path, and a change
// outside those trees can lock the user out of files or open them to others.

const OWNERSHIP_HEADS: ReadonlySet<string> = new Set([
  'chown',
  'chgrp',
  'chflags',
  'setfacl',
  'xattr',
]);

const MODE_OPTION_HEADS: ReadonlySet<string> = new Set(['install', 'mkdir', 'mkfifo', 'mknod']);

const SAFE_ALTERNATIVE =
  'Limit the change to files inside the project or a temporary directory, without -R elsewhere.';

const ownershipDecision = (seg: ShellInvocation): Decision | null => {
  const words = seg.words.slice(1);

  const recursive =
    hasShortOption(words, 'R') ||
    hasLongOption(words, ['--recursive']) ||
    (seg.head === 'xattr' && hasShortOption(words, 'r'));

  for (const word of writeWords(seg)) {
    const resolved = word.kind === 'dynamic' ? null : chmodTargets(word, seg);

    if (resolved === null) {
      return chmodDenial(`${seg.head} target ${word.source} is unresolved. ${SAFE_ALTERNATIVE}`);
    }

    for (const target of resolved) {
      const protectedTarget = checkShellWritePath(target);

      if (protectedTarget !== null) {
        return chmodDenial(
          `${seg.head} would change a protected path (${target}). ${protectedTarget.message}`,
        );
      }

      if (
        !inWriteScope(target, seg.cwd, seg.home) ||
        (recursive && isHomeOrAncestor(target, seg.home))
      ) {
        return chmodDenial(
          `${seg.head} changes ${target}, which is outside the project and temporary directories${recursive ? ' (recursive)' : ''}. ${SAFE_ALTERNATIVE}`,
        );
      }
    }
  }

  return null;
};

// `install -m 4755`, `mkdir -m 04757`, and the like set the same bits that `chmod` refuses.
const modeOptionDecision = (seg: ShellInvocation): Decision | null => {
  for (const value of optionValues(seg.words.slice(1), 'm', ['--mode'])) {
    const verdict = modeDecision(value.value);

    if ('kind' in verdict) {
      return verdict;
    }
  }

  return null;
};

// A mask that leaves others able to write makes every new file world-writable.
const umaskDecision = (seg: ShellInvocation): Decision | null => {
  const [mask] = seg.args;

  if (mask === undefined) {
    return null;
  }

  const numeric = /^[0-7]{1,4}$/u.test(mask);

  const opensWrite = numeric
    ? (Number.parseInt(mask, 8) & 0o002) === 0
    : mask.split(',').some((clause) => /^(?:[oa]|)[a-z]*=[rwxXst]*w/u.test(clause));

  return opensWrite
    ? chmodDenial(`umask ${mask} lets new files be world-writable. Use a mask such as 022 or 077.`)
    : null;
};

const ownershipOrMaskDecision = (seg: ShellInvocation): Decision | null => {
  if (OWNERSHIP_HEADS.has(seg.head)) {
    return ownershipDecision(seg);
  }

  if (MODE_OPTION_HEADS.has(seg.head)) {
    return modeOptionDecision(seg);
  }

  return seg.head === 'umask' ? umaskDecision(seg) : null;
};

export { ownershipOrMaskDecision };
