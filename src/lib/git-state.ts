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

// `input` is written to the command's standard input; it never reaches a shell.
type Probe = (cwd: string, args: readonly string[], input?: string) => ProbeResult | null;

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

  return (cwd, args, input) => {
    const key = JSON.stringify([cwd, args, input ?? null]);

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
          stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'ignore'],
          ...(input !== undefined && { input }),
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

// `git update-index --assume-unchanged` (lowercase tag) and `--skip-worktree`
// (`S` or `s` tag) make Git report local edits as clean. Such a file may hold
// edits that a discard would destroy, so any marker counts as dirty. A failed
// listing fails closed.
const HIDDEN_EDIT_TAG = /^[a-zS]/u;

const hasHiddenEdits = (probe: Probe, dir: string, pathspec?: string): boolean => {
  const args =
    pathspec === undefined
      ? ['ls-files', '-v']
      : ['--literal-pathspecs', 'ls-files', '-v', '--', pathspec];

  const listing = out(probe, dir, args);

  return listing === null || listing.split('\n').some((line) => HIDDEN_EDIT_TAG.test(line));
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

  if (status !== '' || hasHiddenEdits(probe, dir)) {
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

// A linked worktree has its own git directory under the common one. The main checkout and a
// plain repository have one directory for both.
const isLinkedWorktree = (probe: Probe, dir: string): boolean => {
  const listing = out(probe, dir, [
    'rev-parse',
    '--path-format=absolute',
    '--git-dir',
    '--git-common-dir',
  ]);

  const [gitDirectory, commonDirectory, extra] = listing?.split('\n') ?? [];

  return (
    gitDirectory !== undefined &&
    commonDirectory !== undefined &&
    extra === undefined &&
    realOrSelf(gitDirectory) !== realOrSelf(commonDirectory)
  );
};

const pathHasNoChange = (probe: Probe, dir: string, file: string): boolean => {
  const base = ['--literal-pathspecs', 'diff', '--quiet', '--no-ext-diff', '--no-textconv'];
  const worktree = probe(dir, [...base, 'HEAD', '--', file]);
  const index = probe(dir, [...base, '--cached', 'HEAD', '--', file]);

  return worktree?.status === 0 && index?.status === 0 && !hasHiddenEdits(probe, dir, file);
};

// A conflict-side checkout is exempt only for a single literal file that is
// itself unmerged. A directory pathspec also reverts unrelated dirty files.
const pathIsUnmerged = (probe: Probe, dir: string, file: string): boolean => {
  const listing = out(probe, dir, ['--literal-pathspecs', 'ls-files', '--unmerged', '--', file]);

  if (listing === null || listing === '') {
    return false;
  }

  const wanted = path.posix.normalize(file);

  return listing
    .split('\n')
    .every((line) => path.posix.normalize(line.slice(line.indexOf('\t') + 1)) === wanted);
};

interface DiscardCheck {
  readonly paths: readonly string[];
  readonly conflictSide: boolean;
  /** Revision the command copies from; null when it copies from the index. */
  readonly source?: string | null;
}

const rawOutput = (probe: Probe, dir: string, args: readonly string[]): string[] | null => {
  const result = probe(dir, args);

  return result?.status === 0 ? result.stdout.split('\0').filter((entry) => entry !== '') : null;
};

const ancestorsOf = (entry: string): string[] => {
  const found: string[] = [];

  for (let at = entry.lastIndexOf('/'); at > 0; at = entry.lastIndexOf('/', at - 1)) {
    found.push(entry.slice(0, at));
  }

  return found;
};

// True when the commit tracks a path that is untracked or ignored in the
// working tree, or that blocks it as a file where the other side has a
// directory. Writing that commit's files would delete the untracked data. A
// failed query counts as a collision.
const untrackedCollision = (probe: Probe, dir: string, commit: string): boolean => {
  const top = toplevel(probe, dir);

  if (top === null) {
    return true;
  }

  const tracked = rawOutput(probe, top, [
    'ls-tree',
    '-r',
    '--name-only',
    '-z',
    '--full-tree',
    commit,
  ]);

  const others = rawOutput(probe, top, ['ls-files', '--others', '-z', '--full-name']);

  if (tracked === null || others === null) {
    return true;
  }

  const trackedSet = new Set(tracked);
  const otherSet = new Set(others.map((entry) => entry.replace(/\/$/u, '')));

  return (
    [...otherSet].some(
      (entry) => trackedSet.has(entry) || ancestorsOf(entry).some((up) => trackedSet.has(up)),
    ) || tracked.some((entry) => ancestorsOf(entry).some((up) => otherSet.has(up)))
  );
};

// A copy from a revision loses nothing when the revision resolves and none of
// its files would overwrite untracked or ignored files.
const sourceIsSafe = (probe: Probe, dir: string, source: string): boolean => {
  const commit = commitOf(probe, dir, source);

  return commit !== null && !untrackedCollision(probe, dir, commit);
};

// Nothing is discarded when each path has no uncommitted change, or when each
// path is a single unmerged file and the command picks the ours or theirs side.
const discardsNothing = (probe: Probe, dir: string, check: DiscardCheck): boolean => {
  if (
    check.paths.length === 0 ||
    check.paths.length > MAX_PATHS ||
    !check.paths.every(isLiteralPath)
  ) {
    return false;
  }

  if (
    check.source !== undefined &&
    check.source !== null &&
    !sourceIsSafe(probe, dir, check.source)
  ) {
    return false;
  }

  return check.paths.every(
    (file) =>
      pathHasNoChange(probe, dir, file) || (check.conflictSide && pathIsUnmerged(probe, dir, file)),
  );
};

const trackedEntries = (probe: Probe, dir: string, args: readonly string[]): string[] | null =>
  rawOutput(probe, dir, args);

// True when the path names one tracked file, not a directory, a glob, or a missing entry. A path
// that only the source revision tracks counts when nothing exists at the path, so the restore
// cannot replace an untracked file.
const isTrackedFile = (probe: Probe, dir: string, file: string, source: string | null): boolean => {
  if (!isLiteralPath(file) || path.isAbsolute(file) || file.split('/').includes('..')) {
    return false;
  }

  const wanted = path.posix.normalize(file);

  if (wanted === '.' || wanted.endsWith('/')) {
    return false;
  }

  const indexed = trackedEntries(probe, dir, [
    '--literal-pathspecs',
    'ls-files',
    '-z',
    '--',
    wanted,
  ]);

  if (indexed?.length === 1 && path.posix.normalize(indexed[0] ?? '') === wanted) {
    return true;
  }

  if (
    source === null ||
    indexed === null ||
    indexed.length > 0 ||
    existsSync(path.resolve(dir, wanted))
  ) {
    return false;
  }

  const inSource = trackedEntries(probe, dir, [
    '--literal-pathspecs',
    'ls-tree',
    '-r',
    '--name-only',
    '-z',
    source,
    '--',
    wanted,
  ]);

  return inSource?.length === 1 && path.posix.normalize(inSource[0] ?? '') === wanted;
};

// A linked worktree is private to one agent, and each file listed here is one tracked file. A
// restore of such a file replaces edits that live only in this worktree, and the agent that
// asked for it owns them. Whole-tree and directory forms never qualify.
const restoresOnlyTrackedFilesInLinkedWorktree = (
  probe: Probe,
  dir: string,
  paths: readonly string[],
  source: string | null,
): boolean =>
  paths.length > 0 &&
  paths.length <= MAX_PATHS &&
  (source === null || isSafeRevision(source)) &&
  (source === null || commitOf(probe, dir, source) !== null) &&
  isLinkedWorktree(probe, dir) &&
  paths.every((file) => isTrackedFile(probe, dir, file, source));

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

// Resolves symlinks in the nearest existing ancestor of a path that may not
// exist yet, so a link under a temporary root cannot hide a real destination.
const realPlanned = (target: string): string => {
  const missing: string[] = [];
  let current = path.resolve(target);

  while (!existsSync(current) && path.dirname(current) !== current) {
    missing.unshift(path.basename(current));
    current = path.dirname(current);
  }

  return path.join(realOrSelf(current), ...missing);
};

const isUnderTemp = (target: string, roots: readonly string[]): boolean => {
  const real = realPlanned(target);

  return roots.some((root) =>
    [path.resolve(root), realOrSelf(path.resolve(root))].some(
      (resolved) => real === resolved || real.startsWith(`${resolved}${path.sep}`),
    ),
  );
};

export type { DiscardCheck, Probe, ProbeResult };

export {
  DEFAULT_TEMP_ROOTS,
  commitOf,
  containingRefs,
  createGitProbe,
  currentBranchRef,
  discardsNothing,
  hasHiddenEdits,
  headCommit,
  isAncestor,
  isCleanTree,
  isLinkedWorktree,
  isLiteralPath,
  isSafeRevision,
  isUnderTemp,
  out,
  pathHasNoChange,
  reachableFromRemote,
  restoresOnlyTrackedFilesInLinkedWorktree,
  realOrSelf,
  realPlanned,
  sourceIsSafe,
  shortBranch,
  toplevel,
  untrackedCollision,
};
