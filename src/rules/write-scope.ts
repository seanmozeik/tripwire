import { homedir, tmpdir } from 'node:os';

import { resolvePhysicalPath } from '../lib/path-physical';

// Where a mode change or raw write may land without review: the project working tree and the
// temporary directories. Paths are physical, so a link inside the project cannot lead out of it.

const TEMP_ROOTS = [
  '/tmp',
  '/private/tmp',
  '/var/tmp',
  '/private/var/tmp',
  '/var/folders',
  '/private/var/folders',
] as const;

const within = (root: string, candidate: string): boolean =>
  candidate === root || candidate.startsWith(root === '/' ? '/' : `${root}/`);

const physicalTempRoots = (): readonly string[] => {
  const roots = new Set<string>(TEMP_ROOTS);

  for (const root of [...roots, tmpdir()]) {
    roots.add(resolvePhysicalPath(root, null) ?? root);
  }

  return [...roots];
};

/** The project root for a working directory, or null when it is `/`, the home, or above it. */
const projectRoot = (cwd: string | null, home: string = homedir()): string | null => {
  if (cwd === null) {
    return null;
  }

  const root = resolvePhysicalPath(cwd, null);
  const physicalHome = resolvePhysicalPath(home, null) ?? home;

  if (root === null || [home, physicalHome].some((candidate) => within(root, candidate))) {
    return null;
  }

  return root;
};

const inTempRoots = (physicalPath: string): boolean =>
  physicalTempRoots().some((root) => within(root, physicalPath));

/** True when a physical path is under the project root or a temporary directory. */
const inWriteScope = (physicalPath: string, cwd: string | null, home?: string): boolean => {
  const root = projectRoot(cwd, home);

  return inTempRoots(physicalPath) || (root !== null && within(root, physicalPath));
};

const VCS_METADATA: ReadonlySet<string> = new Set(['.git', '.jj', '.hg', '.svn']);

/**
 * True when a physical path is inside a project or worktree under `~/dev`, outside repository
 * metadata. `~/dev` itself is not a project, so a mode change on it does not count.
 */
const inDevTree = (physicalPath: string, home: string = homedir()): boolean => {
  const physicalHome = resolvePhysicalPath(home, null) ?? home;

  return [home, physicalHome].some((candidate) => {
    const root = `${candidate}/dev`;

    if (!physicalPath.startsWith(`${root}/`)) {
      return false;
    }

    const components = physicalPath.slice(root.length + 1).split('/');

    return components.length > 0 && !components.some((component) => VCS_METADATA.has(component));
  });
};

export { inDevTree, inTempRoots, inWriteScope, physicalTempRoots, projectRoot, within };
