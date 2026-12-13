import { lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';

import { resolveShellPath } from '../../bash/cwd';
import { failInspection } from '../syntax';

const parentOf = (current: string, follow: boolean): string => {
  const logical = path.dirname(current);

  try {
    if (!lstatSync(current).isSymbolicLink()) {
      return logical;
    }
  } catch (cause) {
    return cause instanceof Error && 'code' in cause && cause.code === 'ENOENT'
      ? logical
      : failInspection('Unable to inspect a directory link.');
  }

  try {
    const physical = path.dirname(realpathSync(current));

    if (follow) {
      return physical;
    }

    if (physical === realpathSync(logical)) {
      return logical;
    }
  } catch {
    return failInspection('Unable to inspect a directory link.');
  }

  return failInspection('A parent segment may cross a directory link.');
};

// The kernel follows a directory symlink before interpreting the next "..".
// A lexical collapse is valid only when it reaches the same parent.
const traverse = (target: string, cwd: string | null, follow: boolean): string | null => {
  if (!target.includes('..') || !/(?:^|\/)\.\.(?:\/|$)/u.test(target)) {
    return follow ? resolveShellPath(target, cwd) : null;
  }

  let current = path.isAbsolute(target) ? '/' : cwd;

  if (current === null || target.length > 4096) {
    return failInspection('Parent traversal needs a bounded path and a known directory.');
  }

  let parents = 0;

  for (const segment of target.split('/')) {
    if (segment === '..') {
      parents += 1;

      if (parents > 32) {
        failInspection('Too many parent path segments.');
      }

      current = parentOf(current, follow);
    } else if (segment !== '.' && segment !== '') {
      current = current === '/' ? `/${segment}` : `${current}/${segment}`;
    }
  }

  return current;
};

const checkTraversal = (target: string, cwd: string | null): void => {
  traverse(target, cwd, false);
};

const resolveCodeDirectory = (target: string, cwd: string | null): string | null =>
  traverse(target, cwd, true);

export { checkTraversal, resolveCodeDirectory };
