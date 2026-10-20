import { expandCandidates, type ShellInvocation, type ShellProgram } from '../lib/bash';
import { type Decision, allow } from '../lib/decision';
import { tarCreateDecision } from './bulk-copy';
import { fileTransfer } from './file-transfer';
import { collectLinks, type LinkContext } from './write/link-context';
import { linkSourceDecision, shellWriteOperandsDecision } from './write/operands-write';
import { checkWriteWord } from './write/word';
import { xargsInputDecision } from './xargs-input';

// Block writes (via shell redirect, tee, cp, mv, and the commands that edit or remove files) that
// target sensitive files. Catches the exfil-via-redirect gap that path-protect can't see
// because it only watches Edit/Write tool calls.

const WRITING_OPERATORS: ReadonlySet<string> = new Set(['>', '>>', '&>', '&>>']);

const directDecision = (seg: ShellInvocation): Decision | null => {
  if (seg.head === 'xargs') {
    return xargsInputDecision(seg);
  }

  return seg.head === 'tar' ? tarCreateDecision(seg) : null;
};

// Tools that take their protected-path destinations from operands, options, or archive contents.
const segmentDecision = (seg: ShellInvocation, links: LinkContext): Decision | null => {
  if (seg.head === 'tee') {
    for (const word of seg.words.slice(1).filter((candidate) => !candidate.value.startsWith('-'))) {
      const decision = checkWriteWord(word, seg.cwd, { links, splitsIntoArguments: true });

      if (decision !== null) {
        return decision;
      }
    }
  }

  const direct = directDecision(seg);

  if (direct !== null) {
    return direct;
  }

  const linked = linkSourceDecision(seg);

  if (linked !== null) {
    return linked;
  }

  if (['cp', 'mv', 'ln', 'rsync', 'install'].includes(seg.head)) {
    const decision = fileTransfer(seg, links);

    if (decision.kind !== 'allow') {
      return decision;
    }
  }

  return shellWriteOperandsDecision(seg, links);
};

const bashRedirect = (program: ShellProgram): Decision => {
  const links = collectLinks(program);

  for (const redirect of program.redirects) {
    if (WRITING_OPERATORS.has(redirect.op)) {
      const decision = checkWriteWord(redirect.target, redirect.cwd, { links });

      if (decision !== null) {
        return decision;
      }
    }
  }

  for (const seg of program.invocations) {
    // A word with a few known values is judged once for each value.
    const decision =
      (expandCandidates(seg) ?? [seg])
        .map((variant) => segmentDecision(variant, links))
        .find((candidate) => candidate !== null) ?? null;

    if (decision !== null) {
      return decision;
    }
  }

  return allow('bash-redirect');
};

export { bashRedirect };
