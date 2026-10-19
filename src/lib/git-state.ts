import { spawnSync } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { currentEnvironment } from './environment';

// Read-only Git state probe for the Git rules. It spawns `git` without a shell
// from an argv array, with a short timeout and a scrubbed environment, and it
// reports `null` for every failure so callers fail closed. Results are cached
// per probe, and the Git rule creates one probe for each hook event.

interface ProbeResult {
  readonly status: number;
  readonly stdout: string;
}

type Probe = (cwd: string, args: readonly string[]) => ProbeResult | null;

const PROBE_TIMEOUT_MS = 3000;
const PROBE_MAX_BUFFER = 1_048_576;

// Repository config can name programs. These overrides disable the ones a
// read-only query could reach: hooks, the file-system monitor, external diff
// drivers, and the pager.
const HARDENING = [
  '-c',
  'core.hooksPath=/dev/null',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'core.pager=cat',
  '-c',
  'diff.external=',
  '-c',
  'core.askPass=',
  '--no-optional-locks',
] as const;

const probeEnvironment = (): Record<string, string> => {
  const ambient = currentEnvironment();

  return {
    PATH: ambient['PATH'] ?? '/usr/bin:/bin',
    HOME: ambient['HOME'] ?? '/',
    LC_ALL: 'C',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_ATTR_NOSYSTEM: '1',
    GIT_TERMINAL_PROMPT: '0',
    GIT_OPTIONAL_LOCKS: '0',
    GIT_PAGER: 'cat',
  };
};

const createGitProbe = (): Probe => {
  const cache = new Map<string, ProbeResult | null>();

  return (cwd, args) => {
    const key = JSON.stringify([cwd, args]);

    if (cache.has(key)) {
      return cache.get(key) ?? null;
    }

    let result: ProbeResult | null = null;

    try {
      if (path.isAbsolute(cwd) && existsSync(cwd)) {
        const run = spawnSync('git', [...HARDENING, ...args], {
          cwd,
          env: probeEnvironment(),
          encoding: 'utf8',
          timeout: PROBE_TIMEOUT_MS,
          killSignal: 'SIGKILL',
          maxBuffer: PROBE_MAX_BUFFER,
          shell: false,
          stdio: ['ignore', 'pipe', 'ignore'],
        });

        if (run.error === undefined && run.status !== null) {
          result = { status: run.status, stdout: run.stdout };
        }
      }
    } catch {
      result = null;
    }

    cache.set(key, result);

    return result;
  };
};

// Revisions and branch names reach Git as argv entries, so a leading dash or an
// unusual character must never become an option or a revision expression.
const SAFE_REVISION = /^[\w][\w./@^~{}+-]*$/u;

const isSafeRevision = (value: string): boolean =>
  SAFE_REVISION.test(value) && !value.includes('..') && !value.includes('@{-');

const out = (probe: Probe, dir: string, args: readonly string[]): string | null => {
  const result = probe(dir, args);

  return result?.status === 0 ? result.stdout.trim() : null;
};

const commitOf = (probe: Probe, dir: string, revision: string): string | null =>
  isSafeRevision(revision)
    ? out(probe, dir, ['rev-parse', '--verify', '--quiet', `${revision}^{commit}`])
    : null;

const headCommit = (probe: Probe, dir: string): string | null => commitOf(probe, dir, 'HEAD');

// Full ref name of the checked-out branch, or null when detached or unknown.
const currentBranchRef = (probe: Probe, dir: string): string | null =>
  out(probe, dir, ['symbolic-ref', '--quiet', 'HEAD']);

const shortBranch = (ref: string | null): string | null =>
  ref?.startsWith('refs/heads/') === true ? ref.slice('refs/heads/'.length) : null;

// Refs of the given kinds that contain the commit; null when Git fails.
const containingRefs = (
  probe: Probe,
  dir: string,
  commit: string,
  namespaces: readonly string[],
): readonly string[] | null => {
  const listing = out(probe, dir, [
    'for-each-ref',
    `--contains=${commit}`,
    '--format=%(refname)',
    ...namespaces,
  ]);

  return listing === null ? null : listing.split('\n').filter((line) => line !== '');
};

const reachableFromRemote = (probe: Probe, dir: string, commit: string): boolean | null => {
  const refs = containingRefs(probe, dir, commit, ['refs/remotes']);

  return refs === null ? null : refs.length > 0;
};

const isAncestor = (probe: Probe, dir: string, ancestor: string, descendant: string): boolean => {
  const result = probe(dir, ['merge-base', '--is-ancestor', ancestor, descendant]);

  return result?.status === 0;
};

// True only when the working tree and index match HEAD for tracked files and no
// merge, rebase, cherry-pick, or revert is in progress.
const isCleanTree = (probe: Probe, dir: string): boolean => {
  const status = out(probe, dir, [
    'status',
    '--porcelain',
    '--untracked-files=no',
    '--no-renames',
    '--ignore-submodules=none',
  ]);

  if (status !== '') {
    return false;
  }

  const gitDirectory = out(probe, dir, ['rev-parse', '--absolute-git-dir']);

  if (gitDirectory === null) {
    return false;
  }

  return !['MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply'].some(
    (name) => existsSync(path.join(gitDirectory, name)),
  );
};

const GLOB_OR_MAGIC = /[*?[\\]/u;

// A literal pathspec has no glob character, no pathspec magic, and no option
// shape. A directory such as `.` is a literal path.
const isLiteralPath = (value: string): boolean =>
  value !== '' && !value.startsWith('-') && !value.startsWith(':') && !GLOB_OR_MAGIC.test(value);

const MAX_PATHS = 25;

const pathHasNoChange = (probe: Probe, dir: string, file: string): boolean => {
  const base = ['--literal-pathspecs', 'diff', '--quiet', '--no-ext-diff', '--no-textconv'];
  const worktree = probe(dir, [...base, 'HEAD', '--', file]);
  const index = probe(dir, [...base, '--cached', 'HEAD', '--', file]);

  return worktree?.status === 0 && index?.status === 0;
};

const pathIsUnmerged = (probe: Probe, dir: string, file: string): boolean => {
  const listing = out(probe, dir, ['--literal-pathspecs', 'ls-files', '--unmerged', '--', file]);

  return listing !== null && listing !== '';
};

interface DiscardCheck {
  readonly paths: readonly string[];
  readonly conflictSide: boolean;
}

// Nothing is discarded when each path has no uncommitted change, or when each
// path is unmerged and the command picks the ours or theirs side.
const discardsNothing = (probe: Probe, dir: string, check: DiscardCheck): boolean => {
  if (
    check.paths.length === 0 ||
    check.paths.length > MAX_PATHS ||
    !check.paths.every(isLiteralPath)
  ) {
    return false;
  }

  return check.paths.every(
    (file) =>
      pathHasNoChange(probe, dir, file) || (check.conflictSide && pathIsUnmerged(probe, dir, file)),
  );
};

const toplevel = (probe: Probe, dir: string): string | null => {
  const value = out(probe, dir, ['rev-parse', '--show-toplevel']);

  return value === null || value === '' ? null : value;
};

const realOrSelf = (value: string): string => {
  try {
    return realpathSync(value);
  } catch {
    return value;
  }
};

const DEFAULT_TEMP_ROOTS: readonly string[] = [
  '/tmp',
  '/private/tmp',
  '/private/var/folders',
  '/var/folders',
  tmpdir(),
  realOrSelf(tmpdir()),
];

const isUnderTemp = (target: string, roots: readonly string[]): boolean =>
  roots.some((root) => {
    const resolved = path.resolve(root);

    return target === resolved || target.startsWith(`${resolved}${path.sep}`);
  });

export type { DiscardCheck, Probe, ProbeResult };

export {
  DEFAULT_TEMP_ROOTS,
  commitOf,
  containingRefs,
  createGitProbe,
  currentBranchRef,
  discardsNothing,
  headCommit,
  isAncestor,
  isCleanTree,
  isLiteralPath,
  isSafeRevision,
  isUnderTemp,
  out,
  reachableFromRemote,
  realOrSelf,
  shortBranch,
  toplevel,
};
