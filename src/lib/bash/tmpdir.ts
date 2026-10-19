import path from 'node:path';

import type { ShellWord } from './types';

// Roots whose children are scratch space. The roots themselves are not safe to remove.
const TEMPORARY_ROOTS: readonly string[] = [
  '/tmp',
  '/private/tmp',
  '/var/tmp',
  '/private/var/tmp',
  '/var/folders',
  '/private/var/folders',
];

const isSafeTemporaryTemplate = (value: string): boolean =>
  !value.split('/').includes('..') &&
  !value.includes('\0') &&
  TEMPORARY_ROOTS.some((root) => value === root || value.startsWith(`${root}/`));

// A `${TMPDIR:-default}` default replaces the hook value when the real shell has no TMPDIR, so it
// Must name a temporary path too. Without this check `${TMPDIR:-/}` would pass as the hook value.
const tmpdirDefaultIsSafe = (value: string): boolean =>
  path.isAbsolute(value) && isSafeTemporaryTemplate(value);

// The hook process `TMPDIR` is the only inherited variable that policy trusts, and only when it
// names a temporary directory.
const inheritedTemporaryDirectory = (value: string | undefined): ShellWord | null => {
  if (
    value === undefined ||
    !path.isAbsolute(value) ||
    value.includes('\0') ||
    value.split('/').includes('..')
  ) {
    return null;
  }

  const directory = path.resolve(value);

  return isSafeTemporaryTemplate(directory)
    ? {
        source: directory,
        value: directory,
        kind: 'literal',
        range: { start: 0, end: 0 },
        quoted: true,
        variable: 'TMPDIR',
        inherited: true,
      }
    : null;
};

export {
  inheritedTemporaryDirectory,
  isSafeTemporaryTemplate,
  TEMPORARY_ROOTS,
  tmpdirDefaultIsSafe,
};
