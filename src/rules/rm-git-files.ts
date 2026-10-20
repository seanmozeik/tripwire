import { lstatSync } from 'node:fs';
import path from 'node:path';

import { hasVcsSegment, type ShellInvocation, type ShellProgram } from '../lib/bash';
import { discardsNothing, out, toplevel, type Probe } from '../lib/git-state';
import { resolvePhysicalPath } from '../lib/path-physical';

// `rm` of a few literal files inside a Git repository loses no work when each file is untracked,
// ignored, or tracked and identical to HEAD: Git or the file system can recreate the content.
// A tracked file with an edit stays blocked, and so does anything the checks cannot prove.
//
// The decision reads repository state at hook time, so it holds only when no earlier command of
// the same program can change a file. The probe runs `git` from an argv array with no shell.

const MAX_FILES = 25;

// Heads that never change a file or the repository.
const STABLE_HEADS: ReadonlySet<string> = new Set([
  ':',
  '[',
  'basename',
  'cat',
  'cd',
  'date',
  'dirname',
  'echo',
  'false',
  'fd',
  'file',
  'grep',
  'head',
  'ls',
  'popd',
  'printf',
  'pushd',
  'pwd',
  'realpath',
  'rg',
  'rm',
  'sort',
  'stat',
  'tail',
  'test',
  'true',
  'uniq',
  'wc',
]);

const STABLE_GIT_SUBCOMMANDS: ReadonlySet<string> = new Set([
  'check-ignore',
  'diff',
  'log',
  'ls-files',
  'rev-list',
  'rev-parse',
  'show',
  'status',
]);

const writesFile = (seg: ShellInvocation): boolean =>
  seg.redirects.some((redirect) => ['>', '>>', '&>', '&>>', '<>', '>&'].includes(redirect.op));

const keepsFilesStable = (seg: ShellInvocation): boolean => {
  if (writesFile(seg)) {
    return false;
  }

  if (seg.head === 'git') {
    const subcommand = seg.tokens.slice(1).find((token) => !token.startsWith('-'));

    return (
      !seg.tokens.some((token) => token === '-c' || token.startsWith('--exec-path')) &&
      subcommand !== undefined &&
      STABLE_GIT_SUBCOMMANDS.has(subcommand)
    );
  }

  return STABLE_HEADS.has(seg.head);
};

// A loop or a function can run a later command before an earlier one, so every command must be
// stable when the program has either.
const MAY_REORDER = /\b(?:for|while|until|select|function)\b|\(\s*\)/u;

const precedingCommandsAreStable = (seg: ShellInvocation, program: ShellProgram): boolean => {
  const reorders = MAY_REORDER.test(program.source);

  return program.invocations.every(
    (other) => other === seg || keepsFilesStable(other) || (!reorders && other.id > seg.id),
  );
};

const PLAIN_FLAG = /^-[fviI]+$/u;
const PLAIN_LONG_FLAGS: ReadonlySet<string> = new Set(['--force', '--verbose', '--interactive']);

interface Operand {
  readonly value: string;
  readonly source: string;
}

// The file operands of an `rm` that has no recursion or directory option, or null.
const fileOperands = (seg: ShellInvocation): readonly Operand[] | null => {
  if (seg.words.length !== seg.tokens.length || writesFile(seg)) {
    return null;
  }

  const operands: Operand[] = [];
  let endOfFlags = false;

  for (const word of seg.words.slice(1)) {
    if (word.kind !== 'literal') {
      return null;
    }

    if (!endOfFlags && word.value === '--') {
      endOfFlags = true;
    } else if (!endOfFlags && word.value.startsWith('-') && word.value !== '-') {
      if (!PLAIN_FLAG.test(word.value) && !PLAIN_LONG_FLAGS.has(word.value)) {
        return null;
      }
    } else {
      operands.push({ value: word.value, source: word.source });
    }
  }

  return operands.length > 0 && operands.length <= MAX_FILES ? operands : null;
};

// A pattern may stay in the last path component only: `src/zz-*.test.ts` names files in one
// directory, while `*/x` or `**/x` reaches across the tree.
const GLOB_CHARACTERS = /[*?[\]{}\\]/u;

const wideGlob = (operand: Operand): boolean =>
  GLOB_CHARACTERS.test(operand.value) || GLOB_CHARACTERS.test(path.posix.dirname(operand.source));

interface FilePlace {
  readonly top: string;
  readonly relative: string;
}

// The real location of the file inside its repository, or null when it is a directory, sits in
// a VCS directory, or is outside any repository.
const placeOf = (operand: Operand, seg: ShellInvocation, probe: Probe): FilePlace | null => {
  const { value } = operand;
  const base = path.posix.basename(value);

  if (value.endsWith('/') || ['', '.', '..'].includes(base) || wideGlob(operand)) {
    return null;
  }

  const parent = resolvePhysicalPath(path.posix.dirname(value), seg.cwd);

  if (parent === null) {
    return null;
  }

  const file = path.join(parent, base);

  try {
    const kind = lstatSync(file);

    if (kind.isDirectory()) {
      return null;
    }
  } catch {
    // A missing file is judged by its repository state below.
  }

  const top = toplevel(probe, parent);
  const relative = top === null ? null : path.relative(top, file);

  return top === null ||
    relative === null ||
    relative === '' ||
    relative.startsWith('..') ||
    path.isAbsolute(relative) ||
    hasVcsSegment(file)
    ? null
    : { top, relative };
};

// Tracked entries that spell the path, in any letter case: macOS file systems match `Foo.ts` to
// `foo.ts`, so a tracked file under another spelling must not look untracked.
const trackedEntries = (probe: Probe, place: FilePlace): readonly string[] | null => {
  const listing = out(probe, place.top, [
    'ls-files',
    '--cached',
    '--full-name',
    '--',
    `:(icase,literal)${place.relative}`,
  ]);

  return listing === null ? null : listing.split('\n').filter((line) => line !== '');
};

const keepsNoWork = (operand: Operand, seg: ShellInvocation, probe: Probe): boolean => {
  const place = placeOf(operand, seg, probe);
  const tracked = place === null ? null : trackedEntries(probe, place);

  if (place === null || tracked === null) {
    return false;
  }

  if (tracked.length === 0) {
    return true;
  }

  return (
    tracked.length === 1 &&
    tracked[0] === place.relative &&
    discardsNothing(probe, place.top, { paths: [place.relative], conflictSide: false })
  );
};

/**
 * True when `rm` names only literal files that lose no work. `targets` are the operands that the
 * path scope check did not accept.
 */
const rmLosesNoWork = (
  seg: ShellInvocation,
  program: ShellProgram,
  targets: readonly string[],
  probe: Probe,
): boolean => {
  const operands = fileOperands(seg);

  if (
    operands === null ||
    seg.cwd === null ||
    !precedingCommandsAreStable(seg, program) ||
    targets.length === 0
  ) {
    return false;
  }

  const unsafe = new Set(targets);

  return operands
    .filter((operand) => unsafe.has(operand.value))
    .every((operand) => keepsNoWork(operand, seg, probe));
};

export { rmLosesNoWork };
