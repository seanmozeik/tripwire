import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import path from 'node:path';

const resolveExistingPath = (absolutePath: string): string | null => {
  try {
    return realpathSync(absolutePath);
  } catch {
    return null;
  }
};

// A write target may not exist yet. Resolve the deepest existing parent and
// append the missing suffix. If an existing component is a dangling symlink,
// follow its link text before continuing so `alias -> .env` cannot hide a new
// protected target.
const resolveWritePath = (absolutePath: string, seen: Set<string> = new Set<string>()): string => {
  if (seen.has(absolutePath)) {
    return absolutePath;
  }

  seen.add(absolutePath);

  const existing = resolveExistingPath(absolutePath);

  if (existing !== null) {
    return existing;
  }

  try {
    if (lstatSync(absolutePath).isSymbolicLink()) {
      const target = readlinkSync(absolutePath);

      return resolveWritePath(path.resolve(path.dirname(absolutePath), target), seen);
    }
  } catch {
    // The target does not exist. Resolve its parent below.
  }

  const parent = path.dirname(absolutePath);

  if (parent === absolutePath) {
    return absolutePath;
  }

  return path.join(resolveWritePath(parent, seen), path.basename(absolutePath));
};

// A file may appear between inspection and a later read. Check a dangling
// link's destination too, without treating it as an existing allowlisted file.
const resolveReadPath = (absolutePath: string): string | null => {
  const resolved = resolveExistingPath(absolutePath);

  if (resolved !== null) {
    return resolved;
  }

  try {
    if (lstatSync(absolutePath, { throwIfNoEntry: false })?.isSymbolicLink() !== true) {
      return null;
    }
  } catch (cause) {
    if (
      cause instanceof Error &&
      'code' in cause &&
      ['ENOENT', 'ENOTDIR', 'EACCES', 'ELOOP', 'ENAMETOOLONG', 'EPERM'].includes(String(cause.code))
    ) {
      return null;
    }

    throw cause;
  }

  return resolveWritePath(absolutePath);
};

export { resolveExistingPath, resolveReadPath, resolveWritePath };
