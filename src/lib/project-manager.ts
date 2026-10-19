import { existsSync, lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';

type PackageManagerName = 'bun' | 'npm' | 'pnpm' | 'yarn';

const LOCKFILES: readonly (readonly [string, PackageManagerName])[] = [
  ['bun.lock', 'bun'],
  ['bun.lockb', 'bun'],
  ['pnpm-lock.yaml', 'pnpm'],
  ['package-lock.json', 'npm'],
  ['npm-shrinkwrap.json', 'npm'],
  ['yarn.lock', 'yarn'],
];

const MANAGERS: readonly PackageManagerName[] = ['bun', 'npm', 'pnpm', 'yarn'];

const asManager = (name: string): PackageManagerName | null =>
  MANAGERS.find((manager) => manager === name) ?? null;

// An unreadable or invalid package.json declares nothing.
const isUnreadable = (cause: unknown): boolean =>
  cause instanceof SyntaxError || (cause instanceof Error && 'code' in cause);

const packageManagerField = (packageJsonPath: string): PackageManagerName | null => {
  try {
    const parsed: unknown = JSON.parse(readFileSync(packageJsonPath, 'utf8'));

    if (typeof parsed !== 'object' || parsed === null || !('packageManager' in parsed)) {
      return null;
    }

    const field = parsed.packageManager;

    return typeof field === 'string' ? asManager(field.split('@')[0] ?? '') : null;
  } catch (cause) {
    if (isUnreadable(cause)) {
      return null;
    }

    throw cause;
  }
};

const CONFLICT = Symbol('conflict');

// The manager of the lockfiles in one directory. CONFLICT when two disagree.
const lockfileManager = (dir: string): PackageManagerName | typeof CONFLICT | null => {
  const found = new Set<PackageManagerName>();

  for (const [file, manager] of LOCKFILES) {
    if (existsSync(path.join(dir, file))) {
      found.add(manager);
    }
  }

  if (found.size > 1) {
    return CONFLICT;
  }

  return [...found][0] ?? null;
};

const isSymlink = (file: string): boolean => {
  try {
    return lstatSync(file).isSymbolicLink();
  } catch {
    return true;
  }
};

const nearestPackageDirectory = (start: string): string | null => {
  let dir = path.resolve(start);

  for (;;) {
    if (existsSync(path.join(dir, 'package.json'))) {
      return dir;
    }

    const parent = path.dirname(dir);

    if (parent === dir) {
      return null;
    }

    dir = parent;
  }
};

const nearestLockfile = (start: string): PackageManagerName | typeof CONFLICT | null => {
  let dir = start;

  for (;;) {
    const locked = lockfileManager(dir);

    if (locked !== null) {
      return locked;
    }

    const parent = path.dirname(dir);

    if (parent === dir) {
      return null;
    }

    dir = parent;
  }
};

// The manager a project declares: the `packageManager` field of the nearest
// package.json, else the nearest lockfile next to or above it. Null when the
// directory is outside any package, declares nothing, or the evidence
// conflicts (symlinked package.json, field against lockfile, mixed lockfiles).
const projectPackageManager = (cwd: string): PackageManagerName | null => {
  const packageDirectory = nearestPackageDirectory(cwd);

  if (packageDirectory === null) {
    return null;
  }

  const packageJson = path.join(packageDirectory, 'package.json');

  if (isSymlink(packageJson)) {
    return null;
  }

  const declared = packageManagerField(packageJson);
  const locked = nearestLockfile(packageDirectory);

  if (locked === CONFLICT || (declared !== null && locked !== null && declared !== locked)) {
    return null;
  }

  return declared ?? locked;
};

export type { PackageManagerName };

export { projectPackageManager };
