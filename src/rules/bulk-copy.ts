import { homedir } from 'node:os';
import path from 'node:path';

import type { ShellInvocation } from '../lib/bash';
import { deny, merge, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { readProtect } from './read-protect';
import { checkShellWritePath } from './shell-write';
import { parseTarArguments } from './tar-arguments';

// Directories under the home directory that hold credentials. A bulk copy of any directory that
// contains one of them copies the credentials as well, even when no path names a secret file.
const CREDENTIAL_DIRECTORIES = ['.ssh', '.aws', '.gnupg', '.config', '.kube', '.docker'] as const;

const contains = (parent: string, child: string): boolean =>
  parent === child || (parent === '/' ? child.startsWith('/') : child.startsWith(`${parent}/`));

/** True when copying `source` as a tree would include a credential directory or the home directory. */
const containsCredentialTree = (source: string, home: string = homedir()): boolean => {
  const physicalHome = resolvePhysicalPath(home, null) ?? home;

  return [home, physicalHome].some((root) =>
    CREDENTIAL_DIRECTORIES.some((name) => contains(source, path.join(root, name))),
  );
};

const bulkCopyDenial = (source: string): Decision =>
  deny(
    'bulk-copy-credentials',
    `Copying ${source} would include the home directory or a credential directory such as ~/.ssh, ~/.aws, ~/.gnupg, or ~/.config. Copy the specific project files you need instead.`,
  );

/** Deny a source that is, or contains, a credential directory; deny a protected source file. */
const checkBulkCopySource = (source: string, home?: string): Decision | null => {
  if (containsCredentialTree(source, home)) {
    return bulkCopyDenial(source);
  }

  const read = readProtect({ file_path: source });

  return read.kind === 'allow' ? null : read;
};

/** `tar` in create mode reads every source operand into the archive. */
const tarCreateDecision = (command: ShellInvocation): Decision | null => {
  const state = parseTarArguments(command.words.slice(1));

  if (!state.create) {
    return null;
  }

  const decisions: Decision[] = [];

  for (const source of state.sources) {
    const resolved = resolvePhysicalPath(
      source.value,
      source.directory === null
        ? command.cwd
        : (resolvePhysicalPath(source.directory, command.cwd) ?? null),
    );

    if (resolved !== null) {
      const decision = checkBulkCopySource(resolved, command.home);

      if (decision !== null) {
        decisions.push(decision);
      }
    }
  }

  if (state.archive !== null && state.archive !== '-') {
    const archive = resolvePhysicalPath(state.archive, command.cwd);
    const decision = archive === null ? null : checkShellWritePath(archive);

    if (decision !== null) {
      decisions.push(decision);
    }
  }

  return decisions.length === 0 ? null : merge(decisions);
};

export { checkBulkCopySource, containsCredentialTree, tarCreateDecision };
