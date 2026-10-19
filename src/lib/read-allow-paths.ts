import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

// `readProtect.allowPaths` lists absolute directory prefixes whose files the
// read rules do not protect, for fake development data such as a local seed
// directory. Entries are literal paths: no globs, no `..`, and `~` expands to
// the hook's home directory.

const GLOB_CHARACTERS = /[*?[\]{}!]/u;

const homeDirectory = (): string => homedir().replace(/\/+$/u, '');

const realOrSelf = (candidate: string): string => {
  try {
    return realpathSync(candidate);
  } catch {
    return candidate;
  }
};

const expandHome = (entry: string, home: string): string => {
  if (entry === '~') {
    return home;
  }

  return entry.startsWith('~/') ? path.join(home, entry.slice(2)) : entry;
};

const isSameOrAncestor = (candidate: string, directory: string): boolean =>
  candidate === '/' || candidate === directory || directory.startsWith(`${candidate}/`);

// Why an entry is unusable, or null. A prefix that covers the home directory
// would unprotect every credential file in it.
const allowPathProblem = (entry: string): string | null => {
  const home = homeDirectory();
  const expanded = expandHome(entry, home);

  if (expanded.includes('\0') || GLOB_CHARACTERS.test(expanded)) {
    return `readProtect.allowPaths entry ${JSON.stringify(entry)} must be a literal path without glob characters`;
  }

  if (!path.isAbsolute(expanded)) {
    return `readProtect.allowPaths entry ${JSON.stringify(entry)} must be absolute or start with ~/`;
  }

  if (expanded.split('/').includes('..')) {
    return `readProtect.allowPaths entry ${JSON.stringify(entry)} must not contain ".." segments`;
  }

  const normalized = path.normalize(expanded).replace(/\/+$/u, '') || '/';
  const homes = [home, realOrSelf(home)];

  if (homes.some((candidate) => isSameOrAncestor(normalized, candidate))) {
    return `readProtect.allowPaths entry ${JSON.stringify(entry)} covers the home directory; list a subdirectory`;
  }

  return null;
};

const prefixesOf = (entries: readonly string[]): readonly string[] => {
  const home = homeDirectory();
  const prefixes = new Set<string>();

  for (const entry of entries) {
    if (allowPathProblem(entry) === null) {
      const normalized = path.normalize(expandHome(entry, home)).replace(/\/+$/u, '');
      prefixes.add(normalized);
      prefixes.add(realOrSelf(normalized));
    }
  }

  return [...prefixes];
};

let allowedPrefixes: readonly string[] = [];

// The dispatcher sets this from the loaded config before it collects rules.
const setReadAllowPaths = (entries: readonly string[]): void => {
  allowedPrefixes = prefixesOf(entries);
};

// `resolved` is a real path: every symlink is already followed.
const isUnderAllowedPrefix = (resolved: string): boolean =>
  allowedPrefixes.some((prefix) => resolved.startsWith(`${prefix}/`));

export { allowPathProblem, isUnderAllowedPrefix, setReadAllowPaths };
