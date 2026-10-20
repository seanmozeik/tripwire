import type { GitConfig } from '../../lib/config';
import { type Decision, allow, ask, deny } from '../../lib/decision';
import { branchExists } from './checkout';
import {
  type GitInvocation,
  type Handler,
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

const UPDATE_REF_REFUSAL =
  '`git update-ref` directly mutates refs and bypasses normal git operations. Refuse. Tripwire allows it only for `refs/heads/<name>` of an unprotected branch, with a literal name and no `-d`, `--stdin`, or other option.';

const BRANCH_REF = /^refs\/heads\/[\w][\w./-]*$/u;

// `git update-ref refs/heads/<name> <new> [<old>]` moves one local branch pointer. The reflog keeps
// the old tip, and a remote-tracking ref or a tag cannot be the target, so the move cannot fake
// pushed state or break a published tag. A protected branch is refused under any letter case,
// because a case-insensitive file system maps `Main` onto `main`.
const handleUpdateRef: Handler = (ctx) => {
  const operands: string[] = [];
  const { subArgs } = ctx;

  for (let index = 0; index < subArgs.length; index += 1) {
    const argument = subArgs[index] ?? '';

    if (argument === '-m') {
      index += 1;
    } else if (argument.startsWith('-')) {
      if (argument !== '--no-deref' && argument !== '--create-reflog') {
        return deny('git-update-ref', UPDATE_REF_REFUSAL);
      }
    } else {
      operands.push(argument);
    }
  }

  const [ref] = operands;
  const protectedNames = getProtectedBranches(ctx.config).map((name) => name.toLowerCase());

  if (
    ref === undefined ||
    operands.length < 2 ||
    operands.length > 3 ||
    !BRANCH_REF.test(ref) ||
    ref.includes('..') ||
    ref.endsWith('/') ||
    ref.endsWith('.lock') ||
    protectedNames.includes(ref.slice('refs/heads/'.length).toLowerCase())
  ) {
    return deny('git-update-ref', UPDATE_REF_REFUSAL);
  }

  return allow('bash-git');
};

export { branchForceDecision, destructiveRefDecision, handleUpdateRef };
