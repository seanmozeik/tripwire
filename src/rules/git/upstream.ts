import { type Decision, ask } from '../../lib/decision';
import {
  type Probe,
  currentBranchRef,
  headCommit,
  isSafeRevision,
  out,
  shortBranch,
} from '../../lib/git-state';
import { type HandlerCtx, repoDirOf } from './context';
import { hasShortOption, optionArguments } from './option-match';

// Two checks that compare a branch with its remote counterpart: a rebasing
// pull replays local commits, and a commit amend rewrites the last one. Both
// are only safe for commits that no remote holds.

const configValue = (probe: Probe, dir: string, key: string): string | null | undefined => {
  const result = probe(dir, ['config', '--get', key]);

  if (result === null) {
    return undefined;
  }

  return result.status === 0 ? result.stdout.trim() : null;
};

/**
 * True when the branch names an upstream whose remote-tracking ref is gone. The
 * branch may then hold pushed commits that no local ref proves are pushed. A
 * probe failure counts as missing.
 */
const upstreamTrackingMissing = (probe: Probe, dir: string, branch: string): boolean => {
  const remote = configValue(probe, dir, `branch.${branch}.remote`);
  const merge = configValue(probe, dir, `branch.${branch}.merge`);

  if (remote === undefined || merge === undefined) {
    return true;
  }

  if (remote === null || merge === null || remote === '.' || remote === '') {
    return false;
  }

  const name = merge.replace(/^refs\/heads\//u, '');

  return (
    !isSafeRevision(remote) ||
    out(probe, dir, ['rev-parse', '--verify', '--quiet', `refs/remotes/${remote}/${name}`]) === null
  );
};

const REBASE_FALSE = new Set(['false', 'no', 'off', '0']);

const rebaseFromOptions = (args: readonly string[]): boolean | null => {
  let rebase: boolean | null = null;

  for (const argument of args) {
    if (argument === '--no-rebase') {
      rebase = false;
    } else if (argument === '--rebase') {
      rebase = true;
    } else if (argument.startsWith('--rebase=')) {
      rebase = !REBASE_FALSE.has(argument.slice('--rebase='.length));
    } else if (hasShortOption([argument], 'r', 'sXjoSq')) {
      rebase = true;
    }
  }

  return rebase;
};

const rebaseFromConfig = (ctx: HandlerCtx, dir: string, branch: string | null): boolean => {
  const override = ctx.invocation.configOverrides.get('pull.rebase');

  if (override !== undefined) {
    return override === null || !REBASE_FALSE.has(override);
  }

  for (const key of [...(branch === null ? [] : [`branch.${branch}.rebase`]), 'pull.rebase']) {
    const value = configValue(ctx.state.probe, dir, key);

    if (value !== null && value !== undefined) {
      return !REBASE_FALSE.has(value);
    }
  }

  return false;
};

const pullTarget = (probe: Probe, dir: string, operands: readonly string[]): string | null => {
  const [remote, branch] = operands;

  if (remote === undefined || branch === undefined) {
    return out(probe, dir, ['rev-parse', '--verify', '--quiet', '@{upstream}']) === null
      ? null
      : '@{upstream}';
  }

  const ref = `refs/remotes/${remote}/${branch}`;

  return isSafeRevision(remote) &&
    isSafeRevision(branch) &&
    out(probe, dir, ['rev-parse', '--verify', '--quiet', ref]) !== null
    ? ref
    : null;
};

const count = (probe: Probe, dir: string, args: readonly string[]): number | null => {
  const text = out(probe, dir, ['rev-list', '--count', ...args]);

  return text === null || !/^\d+$/u.test(text) ? null : Number(text);
};

const REBASE_ADVICE =
  'Rebasing replays commits that a remote already has under new hashes, which forces a later push and breaks anyone who fetched them. Use `git pull --no-rebase` or `git fetch` and `git merge`, or confirm intent.';

/** Asks when a rebasing pull would replay commits that a remote-tracking ref holds. */
const pullRebaseDecision = (ctx: HandlerCtx): Decision | null => {
  const dir = repoDirOf(ctx);
  const options = optionArguments(ctx.subArgs);
  const { probe } = ctx.state;
  const branch = dir === null ? null : shortBranch(currentBranchRef(probe, dir));

  const rebases =
    rebaseFromOptions(options) ?? (dir === null ? false : rebaseFromConfig(ctx, dir, branch));

  if (!rebases) {
    return null;
  }

  const unknown = ask(
    'git-pull-rebase',
    `Tripwire cannot show that this rebasing \`git pull\` replays only unpushed commits. ${REBASE_ADVICE}`,
  );

  if (dir === null || headCommit(probe, dir) === null) {
    return unknown;
  }

  const target = pullTarget(probe, dir, ctx.positional);

  if (target === null) {
    return unknown;
  }

  const replayed = count(probe, dir, [`${target}..HEAD`]);
  const unpushed = count(probe, dir, ['HEAD', '--not', '--remotes', target]);

  if (replayed === null || unpushed === null) {
    return unknown;
  }

  return replayed > unpushed
    ? ask(
        'git-pull-rebase',
        `\`git pull --rebase\` would replay ${replayed - unpushed} commit(s) that a remote-tracking ref already holds. ${REBASE_ADVICE}`,
      )
    : null;
};

export { pullRebaseDecision, upstreamTrackingMissing };
