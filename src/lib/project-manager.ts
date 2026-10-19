import { existsSync, readFileSync } from 'node:fs';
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

const lockfileManager = (dir: string): PackageManagerName | null => {
  for (const [file, manager] of LOCKFILES) {
    if (existsSync(path.join(dir, file))) {
      return manager;
    }
  }

  return null;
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

// The manager a project declares: the `packageManager` field of the nearest
// package.json, else the nearest lockfile next to or above it. Null when the
// directory is outside any package or declares nothing.
const projectPackageManager = (cwd: string): PackageManagerName | null => {
  const packageDirectory = nearestPackageDirectory(cwd);

  if (packageDirectory === null) {
    return null;
  }

  const declared = packageManagerField(path.join(packageDirectory, 'package.json'));

  if (declared !== null) {
    return declared;
  }

  let dir = packageDirectory;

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

export type { PackageManagerName };

export { projectPackageManager };
