import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import path from 'node:path';

// Physical path resolution: `..` applies to the real parent of the component before it, as the
// kernel does. Lexical `path.resolve` pops the name instead, so `link/../k` differs when `link`
// points into another directory.

const MAX_LINK_DEPTH = 40;

const resolveComponent = (candidate: string, depth: number): string => {
  try {
    return realpathSync(candidate);
  } catch {
    // The component is missing or dangling. A dangling link still redirects the write.
  }

  try {
    if (lstatSync(candidate).isSymbolicLink() && depth < MAX_LINK_DEPTH) {
      const linkText = readlinkSync(candidate);

      return resolveSegments(linkText, path.dirname(candidate), depth + 1);
    }
  } catch {
    // The component does not exist.
  }

  return candidate;
};

const resolveSegments = (target: string, base: string, depth: number): string => {
  let current = path.isAbsolute(target) ? '/' : base;

  for (const segment of target.split('/')) {
    if (segment === '..') {
      current = path.dirname(current);
    } else if (segment !== '' && segment !== '.') {
      current = resolveComponent(path.join(current, segment), depth);
    }
  }

  return current;
};

/** Resolve a path with symlinks followed one component at a time. Null when `cwd` is unknown. */
const resolvePhysicalPath = (target: string, cwd: string | null): string | null => {
  if (!path.isAbsolute(target) && cwd === null) {
    return null;
  }

  const base = cwd === null ? '/' : resolveSegments(cwd, '/', 0);

  return resolveSegments(target, base, 0);
};

export { resolvePhysicalPath };
