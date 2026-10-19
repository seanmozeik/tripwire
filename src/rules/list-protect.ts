import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import { resolveExistingPath } from '../lib/path-resolution';

// Reading a credential file is already refused. Listing the directory that holds it still
// names every key, token, and host file in it, so listing and globbing those directories is
// refused too. Ordinary directories stay listable.
const CREDENTIAL_DIRECTORIES_BELOW_HOME = ['.ssh', '.aws', '.gnupg', '.config/gh'];

const PROBE_NAMES = ['x', 'id_rsa', 'config', 'credentials', 'authorized_keys', 'hosts.yml'];

const credentialDirectories = (): readonly string[] => {
  const homes = new Set<string>();
  const home = homedir();

  if (home.length > 1) {
    homes.add(home.replace(/\/+$/u, ''));

    try {
      homes.add(realpathSync(home));
    } catch {
      // A missing home directory has nothing to protect.
    }
  }

  return [...homes].flatMap((base) =>
    CREDENTIAL_DIRECTORIES_BELOW_HOME.map((directory) => `${base}/${directory}`),
  );
};

const SSH_DIRECTORY = /(?<prefix>^|\/)\.ssh(?:\/|$)/u;

// One path segment of a glob as a regular expression. A leading wildcard does not match a
// name that starts with a dot, as in Python's glob module.
const segmentPattern = (segment: string): string => {
  let source = '';

  for (let index = 0; index < segment.length; index += 1) {
    const character = segment.charAt(index);

    if (character === '*') {
      source += '[^/]*';
    } else if (character === '?') {
      source += '[^/]';
    } else if (character === '[') {
      const end = segment.indexOf(']', index + 2);

      if (end === -1) {
        source += String.raw`\[`;
      } else {
        const body = segment.slice(index + 1, end).replace(/^!/u, '^');
        source += `[${body.replaceAll('\\', String.raw`\\`)}]`;
        index = end;
      }
    } else {
      source += character.replaceAll(/[$()+.[\\\]^{|}]/gu, String.raw`\$&`);
    }
  }

  return /^[*?[]/u.test(segment) ? `(?!\\.)${source}` : source;
};

const globRegex = (pattern: string): RegExp => {
  const segments = pattern.split('/');

  const parts = segments.map((segment, index) => {
    const last = index === segments.length - 1;

    if (segment === '**') {
      return last ? String.raw`(?!\.)[^/]+` : String.raw`(?:(?!\.)[^/]+/)*`;
    }

    return `${segmentPattern(segment)}${last ? '' : '/'}`;
  });

  return new RegExp(`^${parts.join('')}$`, 'u');
};

const within = (candidate: string, directory: string): boolean =>
  candidate === directory || candidate.startsWith(`${directory}/`);

const listingDenied = (
  target: string,
  listing: { readonly recursive: boolean; readonly pattern?: string | undefined },
  cwd: string | null,
): boolean => {
  const candidates = new Set([target]);
  const real = resolveExistingPath(target);

  if (real !== null) {
    candidates.add(real);
  }

  const directories = credentialDirectories();

  for (const candidate of candidates) {
    if (SSH_DIRECTORY.test(candidate) || directories.some((entry) => within(candidate, entry))) {
      return true;
    }

    // A recursive walk from an ancestor reaches the credential directory.
    if (listing.recursive && directories.some((entry) => within(entry, candidate))) {
      return true;
    }
  }

  if (listing.pattern !== undefined) {
    const absolute =
      cwd === null || path.isAbsolute(listing.pattern)
        ? path.posix.normalize(listing.pattern)
        : path.posix.join(cwd, listing.pattern);

    const matcher = globRegex(absolute);

    return directories.some((entry) =>
      [entry, ...PROBE_NAMES.map((name) => `${entry}/${name}`)].some((probe) =>
        matcher.test(probe),
      ),
    );
  }

  return false;
};

const listProtect = (
  target: string,
  listing: { readonly recursive: boolean; readonly pattern?: string | undefined },
  cwd: string | null,
): Decision =>
  listingDenied(target, listing, cwd)
    ? deny(
        'embedded-code',
        `Listing ${JSON.stringify(target)} would reveal the names of credential files. Name the specific non-credential file you need instead.`,
      )
    : allow('embedded-code');

export { listProtect };
