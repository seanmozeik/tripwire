import { readdirSync } from 'node:fs';
import path from 'node:path';

import { resolvePhysicalPath } from '../path-physical';

const GLOB_CHARACTERS = /[*?[]/u;
const MAX_CANDIDATES = 512;

const hasGlobCharacters = (value: string): boolean => GLOB_CHARACTERS.test(value);

const componentRegExp = (pattern: string): RegExp | null => {
  let source = '';

  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index] ?? '';

    if (char === '*') {
      source += '[^/]*';
    } else if (char === '?') {
      source += '[^/]';
    } else if (char === '[') {
      const close = pattern.indexOf(']', index + 2);

      if (close === -1) {
        source += String.raw`\[`;
      } else {
        const body = pattern.slice(index + 1, close).replace(/^[!^]/u, '^');
        source += `[${body.replaceAll('\\', String.raw`\\`)}]`;
        index = close;
      }
    } else {
      source += char.replaceAll(/[$()*+.?[\\\]^{|}]/gu, String.raw`\$&`);
    }
  }

  try {
    return new RegExp(`^${source}$`, 'u');
  } catch {
    return null;
  }
};

// A leading dot is matched only by a pattern that spells it, as in the shell without `dotglob`.
const matchesComponent = (pattern: string, name: string): boolean => {
  if (name.startsWith('.') && !pattern.startsWith('.') && !pattern.startsWith('[')) {
    return false;
  }

  return componentRegExp(pattern)?.test(name) ?? true;
};

const listDirectory = (directory: string): string[] => {
  try {
    return readdirSync(resolvePhysicalPath(directory, null) ?? directory);
  } catch {
    return [];
  }
};

const expandComponent = (
  prefixes: readonly string[],
  component: string,
  extraNames: readonly string[],
): string[] => {
  if (component === '' || component === '.') {
    return [...prefixes];
  }

  const next: string[] = [];

  for (const prefix of prefixes) {
    if (hasGlobCharacters(component)) {
      const names = new Set([...listDirectory(prefix), ...extraNames]);

      for (const name of names) {
        if (matchesComponent(component, name)) {
          next.push(path.join(prefix, name));
        }
      }
    } else {
      next.push(path.join(prefix, component));
    }
  }

  return next;
};

/**
 * Every path a glob could name: real directory entries that match each component, plus any of the
 * given extra names that match. The extra names cover files that do not exist yet. Null when the
 * set is too large to inspect or the working directory is unknown for a relative pattern.
 */
const globCandidates = (
  pattern: string,
  cwd: string | null,
  extraNames: readonly string[],
): string[] | null => {
  if (!path.isAbsolute(pattern) && cwd === null) {
    return null;
  }

  let prefixes = [path.isAbsolute(pattern) ? '/' : (cwd ?? '/')];

  for (const component of pattern.split('/')) {
    prefixes = expandComponent(prefixes, component, extraNames);

    if (prefixes.length > MAX_CANDIDATES) {
      return null;
    }
  }

  return prefixes;
};

export { globCandidates, hasGlobCharacters };
