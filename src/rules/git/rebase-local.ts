import {
  type Probe,
  commitOf,
  currentBranchRef,
  isSafeRevision,
  out,
  shortBranch,
} from '../../lib/git-state';
import type { parseRebaseArguments } from '../git-rebase-options';
import { type HandlerCtx, getProtectedBranches, has, refDirOf } from './context';
import { upstreamTrackingMissing } from './upstream';

const commitCount = (probe: Probe, dir: string, args: readonly string[]): number | null => {
  const value = out(probe, dir, ['rev-list', '--count', ...args]);

  return value === null || !/^\d+$/u.test(value) ? null : Number(value);
};

// Options of a plain rebase that neither run a program nor pick an external strategy.
const PLAIN_REBASE_FLAG =
  /^(?:-[qvnfm]+|--quiet|--verbose|--stat|--no-stat|--no-verify|--verify|--ff|--no-ff|--force-rebase|--keep-base|--no-keep-base|--autosquash|--no-autosquash|--no-update-refs|--reapply-cherry-picks|--no-reapply-cherry-picks|--apply|--merge|--fork-point|--no-fork-point|--rebase-merges|--no-rebase-merges|--empty=(?:drop|keep|stop|ask))$/u;

interface RebaseWords {
  readonly options: readonly string[];
  readonly revisions: readonly string[];
}

// Splits the arguments into option words and revision words. The value of `--onto` is a revision.
const rebaseWords = (subArgs: readonly string[]): RebaseWords => {
  const options: string[] = [];
  const revisions: string[] = [];

  for (let index = 0; index < subArgs.length; index += 1) {
    const argument = subArgs[index] ?? '';

    if (argument === '--onto') {
      revisions.push(subArgs[index + 1] ?? '');
      index += 1;
    } else if (argument.startsWith('--onto=')) {
      revisions.push(argument.slice('--onto='.length));
    } else if (argument.startsWith('-')) {
      options.push(argument);
    } else {
      revisions.push(argument);
    }
  }

  return { options, revisions };
};

const isPlainRebase = (
  ctx: HandlerCtx,
  args: ReturnType<typeof parseRebaseArguments>,
): args is ReturnType<typeof parseRebaseArguments> & { readonly upstream: string } => {
  if (
    args.interactive ||
    args.exec ||
    args.operation !== undefined ||
    args.branch !== undefined ||
    args.upstream === undefined ||
    has(ctx.subArgs, '--root', '--autostash', '--')
  ) {
    return false;
  }

  const { options, revisions } = rebaseWords(ctx.subArgs);

  return (
    options.every((flag) => PLAIN_REBASE_FLAG.test(flag)) &&
    revisions.every((revision) => isSafeRevision(revision))
  );
};

// `git rebase <base>` of the checked-out branch rewrites the commits in `<base>..HEAD`. When no
// remote-tracking ref holds any of them, no other copy can diverge, and the old commits stay in
// the reflog. A protected branch is never rebased, and a branch whose configured upstream has no
// tracking ref may hold pushed commits that no local ref proves.
const rebaseRewritesOnlyLocal = (
  ctx: HandlerCtx,
  args: ReturnType<typeof parseRebaseArguments>,
): boolean => {
  const dir = refDirOf(ctx);

  if (dir === null || !isPlainRebase(ctx, args)) {
    return false;
  }

  const { probe } = ctx.state;
  const branch = shortBranch(currentBranchRef(probe, dir));

  if (
    branch === null ||
    getProtectedBranches(ctx.config).includes(branch) ||
    upstreamTrackingMissing(probe, dir, branch)
  ) {
    return false;
  }

  const base = commitOf(probe, dir, args.upstream);
  const onto = args.onto === undefined ? base : commitOf(probe, dir, args.onto);

  if (base === null || onto === null) {
    return false;
  }

  const all = commitCount(probe, dir, [`${base}..HEAD`]);
  const local = commitCount(probe, dir, [`${base}..HEAD`, '--not', '--remotes']);

  return all !== null && local !== null && all === local;
};

export { commitCount, rebaseRewritesOnlyLocal };
