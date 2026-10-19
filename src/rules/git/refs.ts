import type { GitConfig } from '../../lib/config';
import { type Decision, ask, deny } from '../../lib/decision';
import { isCleanTree } from '../../lib/git-state';
import {
  type GitInvocation,
  type HandlerCtx,
  getProtectedBranches,
  positionalOf,
  repoDirOf,
} from './context';
import { hasShortOption, optionArguments } from './option-match';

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

  return force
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

// `git apply -R / --index / --3way / --reject` writes over local edits or leaves
// conflict markers in them. It is safe only on a clean tracked tree.
const applyTouchesDirtyTree = (ctx: HandlerCtx): Decision | null => {
  const rewrites =
    hasShortOption(ctx.flags, 'R3') || ctx.flags.some((flag) => REWRITING_FLAGS.has(flag));

  if (!rewrites) {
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
