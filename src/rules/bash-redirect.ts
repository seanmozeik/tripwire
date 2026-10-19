import type { ShellProgram, ShellWord } from '../lib/bash';
import { globCandidates, hasGlobCharacters } from '../lib/bash/glob-targets';
import { type Decision, allow, deny } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { tarCreateDecision } from './bulk-copy';
import { fileTransfer } from './file-transfer';
import { PROTECTED_COMPONENT_NAMES } from './protected-names';
import { checkShellWritePath } from './shell-write';
import { checkShellWriteTemplate } from './shell-write-template';
import { xargsInputDecision } from './xargs-input';

// Block writes (via shell redirect, tee, cp, mv) that target sensitive
// Files. Catches the exfil-via-redirect gap that path-protect can't see
// Because it only watches Edit/Write tool calls.

const unresolvedTarget = (): Decision =>
  deny(
    'redirect-dynamic-target',
    'Redirect or write target is unresolved. Use a literal absolute path or a known working directory.',
  );

// A glob can name any entry that exists now, or one that an earlier command creates. Check the
// literal text, every matching directory entry, and every protected name the pattern could spell.
const checkGlobTarget = (value: string, cwd: string | null): Decision | null => {
  const candidates = globCandidates(value, cwd, PROTECTED_COMPONENT_NAMES);

  if (candidates === null) {
    return unresolvedTarget();
  }

  for (const candidate of [value, ...candidates]) {
    const target = resolvePhysicalPath(candidate, cwd);
    const decision = target === null ? unresolvedTarget() : checkShellWritePath(target);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

// Redirect targets may hold one guessed path segment: an unquoted split makes the redirect
// ambiguous, so it writes nothing. Operands that become several arguments need quotes.
const checkWord = (
  word: ShellWord,
  cwd: string | null,
  splitsIntoArguments = false,
): Decision | null => {
  if (word.segmentTemplate !== undefined && (!splitsIntoArguments || word.quoted)) {
    return checkShellWriteTemplate(word.segmentTemplate, cwd);
  }

  if (word.kind === 'dynamic' || word.kind === 'background-pid') {
    return unresolvedTarget();
  }

  if (hasGlobCharacters(word.value)) {
    return checkGlobTarget(word.value, cwd);
  }

  const target = resolvePhysicalPath(word.value, cwd);

  return target === null ? unresolvedTarget() : checkShellWritePath(target);
};

const bashRedirect = (program: ShellProgram): Decision => {
  for (const redirect of program.redirects) {
    if (
      redirect.op === '>' ||
      redirect.op === '>>' ||
      redirect.op === '&>' ||
      redirect.op === '&>>'
    ) {
      const decision = checkWord(redirect.target, redirect.cwd);

      if (decision !== null) {
        return decision;
      }
    }
  }

  for (const seg of program.invocations) {
    const argumentWords = seg.words.slice(1).filter((word) => !word.value.startsWith('-'));

    if (seg.head === 'tee') {
      for (const word of argumentWords) {
        const decision = checkWord(word, seg.cwd, true);

        if (decision !== null) {
          return decision;
        }
      }
    }

    if (seg.head === 'xargs') {
      const decision = xargsInputDecision(seg);

      if (decision !== null) {
        return decision;
      }
    }

    if (seg.head === 'tar') {
      const decision = tarCreateDecision(seg);

      if (decision !== null) {
        return decision;
      }
    }

    if (['cp', 'mv', 'ln', 'rsync', 'install'].includes(seg.head)) {
      const decision = fileTransfer(seg);

      if (decision.kind !== 'allow') {
        return decision;
      }
    }
  }

  return allow('bash-redirect');
};

export { bashRedirect };
