import type { ShellInvocation } from './types';

// A `mktemp` variable names a path that no other command has touched. Any later command that can
// Replace or relink that path (or links created under it) ends the trust. Two shared counters
// Record such commands. They live on the environment object that every clone shares, so a hazard
// Inside a loop, subshell, branch, or function body is visible after it, and each trusted value
// Remembers the counters it was created under.

interface TempTaint {
  /** Commands that may create a link or extract an archive inside a trusted directory. */
  link: number;
  /** Commands that may replace the trusted path itself; they also count as link commands. */
  replace: number;
}

interface TrustedTempValue {
  readonly variable: string;
  readonly directory: boolean;
  readonly link: number;
  readonly replace: number;
}

type TempKind = 'file' | 'directory';

const emptyTaint = (): TempTaint => ({ link: 0, replace: 0 });

const taintMark = (taint: TempTaint): number => taint.link + taint.replace;

const newTrustedTemp = (variable: string, kind: TempKind, taint: TempTaint): TrustedTempValue => ({
  variable,
  directory: kind === 'directory',
  link: taint.link,
  replace: taint.replace,
});

// The bare variable survives link creation under it; a path below it needs a directory with no
// Link-capable command since its creation.
const isTempStillTrusted = (
  temp: TrustedTempValue,
  taint: TempTaint,
  hasSuffix: boolean,
): boolean =>
  temp.replace === taint.replace && (!hasSuffix || (temp.directory && temp.link === taint.link));

const REPLACING_HEADS: ReadonlySet<string> = new Set([
  'ln',
  'link',
  'mv',
  'install',
  'rsync',
  'cpio',
  'ditto',
  'pax',
  'bsdtar',
  'gtar',
  'unzip',
  '7z',
  '7za',
  '7zr',
  'jar',
  'mkfifo',
  'mknod',
  'hdiutil',
  'mount',
  'source',
  '.',
]);

const LINKING_GIT_SUBCOMMANDS: ReadonlySet<string> = new Set([
  'clone',
  'worktree',
  'submodule',
  'checkout',
  'restore',
  'switch',
  'reset',
  'pull',
  'merge',
  'rebase',
  'stash',
  'cherry-pick',
  'revert',
  'apply',
  'am',
]);

const INTERPRETER =
  /^(?:python[\d.]*|pypy[\d.]*|node(?:js)?|bun|deno|perl|ruby|php|lua|osascript|g?awk|mawk|nawk|sh|bash|zsh|dash|ksh)$/u;

const INLINE_FLAGS: ReadonlySet<string> = new Set(['-c', '-e', '-E', '-p', '--eval']);

const hasInlineSource = (invocation: ShellInvocation): boolean =>
  invocation.flags.some((flag) => INLINE_FLAGS.has(flag) || /^-[A-Za-z]*[ceEp]$/u.test(flag)) ||
  invocation.args.includes('-') ||
  invocation.redirects.some((redirect) => ['<<', '<<<'].includes(redirect.op));

const COPY_LINK_FLAGS =
  /^-[A-Za-z]*[slRraPHd]|^--(?:symbolic-link|link|recursive|archive|no-dereference)/u;

const isExtractingTar = (invocation: ShellInvocation): boolean => {
  const [first] = invocation.args;

  return (
    invocation.flags.some((flag) => /^-[A-Za-z]*[xr]|^--(?:extract|get|append)/u.test(flag)) ||
    (first !== undefined && /^[A-Za-z]*[xr][A-Za-z]*$/u.test(first))
  );
};

// A move cannot put foreign data at a random `mktemp` name when its destination is a literal path
// Or when every operand is itself a trusted temporary path.
const isHarmlessMove = (invocation: ShellInvocation): boolean => {
  const operands = invocation.words.slice(1).filter((word) => !word.value.startsWith('-'));
  const destination = operands.at(-1);

  if (invocation.flags.some((flag) => /^-[A-Za-z]*T|^--no-target-directory/u.test(flag))) {
    return false;
  }

  if (operands.length >= 2 && operands.every((word) => word.kind === 'trusted-temp-path')) {
    return true;
  }

  return (
    operands.length >= 2 &&
    destination?.kind === 'literal' &&
    !/[*?[]/u.test(destination.value) &&
    operands.every((word) => word.kind === 'literal' || word.kind === 'trusted-temp-path') &&
    (invocation.cwd !== null || destination.value.startsWith('/'))
  );
};

/**
 * The hazard a command poses to trusted `mktemp` paths. A script file or archive is data the
 * policy does not read, so only commands that name a link, replacement, extraction, or inline
 * code are counted.
 */
const tempHazardOf = (invocation: ShellInvocation): 'replace' | 'link' | null => {
  const { head } = invocation;

  if (head === 'mv') {
    return isHarmlessMove(invocation) ? null : 'replace';
  }

  if (REPLACING_HEADS.has(head) || head.startsWith('mount_')) {
    return 'replace';
  }

  if (head === 'zip') {
    return invocation.flags.some((flag) => /^-[A-Za-z]*y|^--symlinks/u.test(flag))
      ? 'replace'
      : null;
  }

  if (head === 'cp') {
    return invocation.flags.some((flag) => COPY_LINK_FLAGS.test(flag)) ? 'replace' : null;
  }

  if (head === 'tar') {
    return isExtractingTar(invocation) ? 'replace' : null;
  }

  if (head === 'git') {
    return invocation.args.some((arg) => LINKING_GIT_SUBCOMMANDS.has(arg)) ? 'link' : null;
  }

  if (INTERPRETER.test(head)) {
    return hasInlineSource(invocation) ? 'replace' : null;
  }

  return null;
};

const noteTempHazard = (invocation: ShellInvocation, taint: TempTaint): void => {
  const hazard = tempHazardOf(invocation);

  if (hazard === 'replace') {
    taint.replace += 1;
    taint.link += 1;
  } else if (hazard === 'link') {
    taint.link += 1;
  }
};

export {
  emptyTaint,
  isTempStillTrusted,
  newTrustedTemp,
  noteTempHazard,
  taintMark,
  tempHazardOf,
  type TempKind,
  type TempTaint,
  type TrustedTempValue,
};
