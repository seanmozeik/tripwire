import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import { pathPattern } from '../lib/filename-pattern';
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

interface Listing {
  readonly recursive: boolean;
  readonly pattern?: string | undefined;
  readonly includeHidden?: boolean;
}

const within = (candidate: string, directory: string): boolean =>
  candidate === directory || candidate.startsWith(`${directory}/`);

const listingDenied = (target: string, listing: Listing, cwd: string | null): boolean => {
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

    const matcher = pathPattern(absolute, listing);

    if (matcher === null) {
      return true;
    }

    return directories.some((entry) =>
      [entry, ...PROBE_NAMES.map((name) => `${entry}/${name}`)].some((probe) => matcher(probe)),
    );
  }

  return false;
};

const listProtect = (target: string, listing: Listing, cwd: string | null): Decision =>
  listingDenied(target, listing, cwd)
    ? deny(
        'embedded-code',
        `Listing ${JSON.stringify(target)} would reveal the names of credential files. Name the specific non-credential file you need instead.`,
      )
    : allow('embedded-code');

export { listProtect };
