import { existsSync } from 'node:fs';
import path from 'node:path';

// A working directory counts as a project only when a repository or manifest marker sits at the
// Directory or one of its ancestors below the home directory. Depth alone does not make a project:
// `/usr/local` and `~/Library` are two segments deep.
const PROJECT_MARKERS: readonly string[] = [
  '.git',
  'package.json',
  'Cargo.toml',
  'pyproject.toml',
  'go.mod',
  'Package.swift',
  'build.gradle',
  'build.gradle.kts',
  'Gemfile',
  'mise.toml',
  'deno.json',
  'deno.jsonc',
  'bun.lock',
  'bun.lockb',
];

// Directories under the home directory that are never project roots.
const HOME_NON_PROJECT_TREES: readonly string[] = [
  'Library',
  'Documents',
  'Desktop',
  'Downloads',
  '.ssh',
  '.aws',
  '.config',
  '.gnupg',
];

const SYSTEM_ROOTS: readonly string[] = [
  '/usr',
  '/etc',
  '/opt',
  '/var',
  '/private/etc',
  '/private/var',
  '/Library',
  '/System',
  '/Applications',
  '/bin',
  '/sbin',
];

const TEMPORARY_SUBTREES: readonly string[] = [
  '/var/folders',
  '/var/tmp',
  '/private/var/folders',
  '/private/var/tmp',
];

const isUnder = (candidate: string, root: string): boolean =>
  candidate === root || candidate.startsWith(`${root}/`);

const isNonProjectLocation = (cwd: string, home: string): boolean =>
  HOME_NON_PROJECT_TREES.some((name) => isUnder(cwd, path.join(home, name))) ||
  (SYSTEM_ROOTS.some((root) => isUnder(cwd, root)) &&
    !TEMPORARY_SUBTREES.some((root) => isUnder(cwd, root)));

const hasMarkerAt = (directory: string): boolean =>
  PROJECT_MARKERS.some((marker) => existsSync(path.join(directory, marker)));

const hasProjectMarker = (cwd: string, home: string): boolean => {
  let directory = cwd;

  while (directory !== '/' && directory !== home && directory !== path.dirname(directory)) {
    if (hasMarkerAt(directory)) {
      return true;
    }

    directory = path.dirname(directory);
  }

  return false;
};

const isProjectCwd = (
  cwd: string | null,
  home: string,
  hasMarker: (directory: string, home: string) => boolean = hasProjectMarker,
): cwd is string => {
  if (cwd === null) {
    return false;
  }

  const resolved = path.resolve(cwd);

  return (
    resolved !== home &&
    resolved.split('/').filter(Boolean).length >= 2 &&
    !isNonProjectLocation(resolved, home) &&
    hasMarker(resolved, home)
  );
};

export { hasProjectMarker, isProjectCwd };
