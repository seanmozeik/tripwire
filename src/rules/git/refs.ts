import type { GitConfig } from '../../lib/config';
import { type Decision, ask, deny } from '../../lib/decision';
import { isCleanTree } from '../../lib/git-state';
import { branchExists } from './checkout';
import {
  type GitInvocation,
  type HandlerCtx,
  getProtectedBranches,
  positionalOf,
  repoDirOf,
} from './context';
import { hasShortOption, optionArguments } from './option-match';
import { applyOnlyReports, patchesAreKnown, resolveOperand } from './patch-ledger';

// Commands that move or delete refs, or rewrite files over local edits. A
// protected branch is denied; anything else asks, because each of these
// destroys state that a plain `git commit` or `git branch <name>` never does.

const protectedName = (argument: string, config: GitConfig): string | null => {
  const base = argument.replace(/@\{.*$/u, '').replace(/^refs\/heads\//u, '');

  return getProtectedBranches(config).find((name) => name === base) ?? null;
};

const firstProtected = (arguments_: readonly string[], config: GitConfig): string | null => {
  for (const argument of arguments_) {
    const hit = protectedName(argument, config);

    if (hit !== null) {
      return hit;
    }
  }

  return null;
};

// `git reflog delete` and `git symbolic-ref -d` drop recovery history or a ref.
const destructiveRefDecision = (inv: GitInvocation, config: GitConfig): Decision | null => {
  const args = optionArguments(inv.subArgs);
  const operands = positionalOf(args);

  if (inv.subcommand === 'reflog' && inv.subArgs[0] === 'delete') {
    const hit = firstProtected(operands.slice(1), config);

    return hit === null
      ? ask(
          'git-reflog-delete',
          '`git reflog delete` removes recovery history. Confirm the entry and intent.',
        )
      : deny(
          'git-reflog-delete',
          `\`git reflog delete\` on protected branch \`${hit}\` removes its recovery history. Refuse.`,
        );
  }

  if (
    inv.subcommand === 'symbolic-ref' &&
    (hasShortOption(args, 'd', 'm') || args.includes('--delete'))
  ) {
    const hit = firstProtected(operands, config);

    return hit === null
      ? ask(
          'git-symbolic-ref-delete',
          '`git symbolic-ref --delete` removes a symbolic ref. Confirm the ref and intent.',
        )
      : deny(
          'git-symbolic-ref-delete',
          `\`git symbolic-ref --delete\` on protected branch \`${hit}\` is refused.`,
        );
  }

  return null;
};

const FORCE_MESSAGE =
  'overwrites an existing branch pointer, which can orphan commits that only that branch held';

// `git branch -f <name> <start>` and `-M`, `-C`: protected targets are denied.
const branchForceDecision = (ctx: HandlerCtx): Decision | null => {
  const args = optionArguments(ctx.subArgs);
  const force = hasShortOption(args, 'fMC', 'u') || args.includes('--force');
  const move = hasShortOption(args, 'mM', 'u') || args.includes('--move');

  if (!force && !move) {
    return null;
  }

  const targets = ctx.positional;
  const hit = firstProtected(force && !move ? targets.slice(0, 1) : targets, ctx.config);

  if (hit !== null) {
    return deny(
      'git-branch-force-protected',
      `\`git branch\` ${force ? '-f / -M / -C' : '-m'} on protected branch \`${hit}\` ${FORCE_MESSAGE}. Refuse.`,
    );
  }

  // `git branch -f <name> <start>` for a name that does not exist yet only creates a branch.
  const plainForce = hasShortOption(args, 'f', 'u') || args.includes('--force');

  const creates =
    plainForce &&
    !hasShortOption(args, 'MCm', 'u') &&
    targets[0] !== undefined &&
    !branchExists(ctx, repoDirOf(ctx), targets[0]);

  return force && !creates
    ? ask(
        'git-branch-force',
        `\`git branch -f\` ${FORCE_MESSAGE}. Check \`git log <branch>\` for commits that exist nowhere else, then confirm intent.`,
      )
    : null;
};

const REWRITING_FLAGS: ReadonlySet<string> = new Set([
  '--reverse',
  '--index',
  '--3way',
  '--reject',
]);

const CONFLICT_FLAGS: ReadonlySet<string> = new Set(['--index', '--3way', '--reject']);

// A plain reverse of a patch file that `git apply --check --reverse` accepts in the current tree
// removes exactly the patch's hunks, and applying the same file forward puts them back. The
// check writes nothing.
const reversesCleanly = (ctx: HandlerCtx): boolean => {
  const dir = repoDirOf(ctx);

  if (
    dir === null ||
    ctx.positional.length === 0 ||
    !ctx.flags.every((flag) => flag === '-R' || flag === '--reverse')
  ) {
    return false;
  }

  return ctx.positional.every((operand) => {
    const file = resolveOperand(dir, operand);

    return (
      file !== null &&
      ctx.state.probe(dir, ['apply', '--check', '--reverse', '--', file])?.status === 0
    );
  });
};

// `git apply -R / --index / --3way / --reject` writes over local edits or leaves
// conflict markers in them. It is safe only on a clean tracked tree. A plain reverse of a patch
// that this program saved from `git diff`, that `git apply --check` accepted, or that the probe
// shows reverses cleanly, is also safe: the patch undoes the removal, and a checked patch applies
// without conflicts.
const applyTouchesDirtyTree = (ctx: HandlerCtx): Decision | null => {
  const rewrites =
    hasShortOption(ctx.flags, 'R3') || ctx.flags.some((flag) => REWRITING_FLAGS.has(flag));

  if (!rewrites || applyOnlyReports(ctx.flags)) {
    return null;
  }

  const conflicts =
    hasShortOption(ctx.flags, '3') || ctx.flags.some((flag) => CONFLICT_FLAGS.has(flag));

  if (
    !conflicts &&
    (patchesAreKnown(ctx.state.patches, ctx.invocation.repoDir, ctx.flags, ctx.positional) ||
      reversesCleanly(ctx))
  ) {
    return null;
  }

  const dir = repoDirOf(ctx);

  return dir !== null && isCleanTree(ctx.state.probe, dir)
    ? null
    : ask(
        'git-apply-dirty-tree',
        '`git apply -R / --index / --3way / --reject` rewrites files that have uncommitted changes or leaves conflict markers in them. Commit or save the changes first, or confirm intent.',
      );
};

export { applyTouchesDirtyTree, branchForceDecision, destructiveRefDecision };
