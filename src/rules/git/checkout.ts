import { existsSync } from 'node:fs';
import path from 'node:path';

import { type Decision, allow, ask, deny } from '../../lib/decision';
import {
  commitOf,
  discardsNothing,
  isCleanTree,
  isSafeRevision,
  out,
  restoresOnlyTrackedFilesInLinkedWorktree,
} from '../../lib/git-state';
import {
  type HandlerCtx,
  type Handler,
  SAVE_PATCH_ADVICE,
  getProtectedBranches,
  repoDirOf,
} from './context';
import { hasShortOption, optionArguments } from './option-match';

// `git checkout` and `git switch` replace working-tree files, reset branches,
// and merge local changes. Checks run on option spellings that
// `expandLongOptions` has already made exact.

const PLAIN_FLAGS: ReadonlySet<string> = new Set([
  '-q',
  '--quiet',
  '--progress',
  '--no-progress',
  '--overlay',
  '--no-overlay',
]);

const PATHSPEC_MAGIC = /[*?[]|^:/u;

// Options of `checkout` that consume the next word.
const VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '--orphan',
  '--conflict',
  '--pathspec-from-file',
]);

interface CheckoutOperands {
  readonly operands: readonly string[];
  readonly separated: boolean;
  readonly tail: readonly string[];
}

const checkoutOperands = (args: readonly string[]): CheckoutOperands => {
  const separator = args.indexOf('--');
  const before = separator === -1 ? args : args.slice(0, separator);
  const operands: string[] = [];

  for (let index = 0; index < before.length; index += 1) {
    const argument = before[index] ?? '';

    if (VALUE_OPTIONS.has(argument) || /^-[a-zA-Z]*[bB]$/u.test(argument)) {
      index += 1;
    } else if (!argument.startsWith('-')) {
      operands.push(argument);
    }
  }

  return {
    operands,
    separated: separator !== -1,
    tail: separator === -1 ? [] : args.slice(separator + 1),
  };
};

// Name given to `-B` or `-C` (or `--force-create`): the word after the flag, or
// the rest of the cluster.
const forcedBranchName = (
  args: readonly string[],
  letter: string,
  long: string | null,
): string | null => {
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (argument === '--') {
      return null;
    }

    if (long !== null && argument === long) {
      return args[index + 1] ?? null;
    }

    if (long !== null && argument.startsWith(`${long}=`)) {
      return argument.slice(long.length + 1);
    }

    const cluster = /^-[a-zA-Z]*?(?<letter>[bBcC])(?<rest>.*)$/u.exec(argument);

    if (cluster?.groups?.['letter'] === letter && !argument.startsWith('--')) {
      const rest = cluster.groups['rest'] ?? '';

      return rest === '' ? (args[index + 1] ?? null) : rest;
    }
  }

  return null;
};

const branchExists = (ctx: HandlerCtx, dir: string | null, name: string): boolean => {
  if (dir === null) {
    return true;
  }

  return (
    out(ctx.state.probe, dir, ['rev-parse', '--verify', '--quiet', `refs/heads/${name}`]) !== null
  );
};

// `-B` and `-C` point an existing branch at a new commit, which can orphan
// commits that only the branch held.
const resetBranchDecision = (
  ctx: HandlerCtx,
  name: string | null,
  rule: string,
  flag: string,
): Decision | null => {
  if (name === null) {
    return null;
  }

  if (getProtectedBranches(ctx.config).includes(name)) {
    return deny(rule, `\`${flag} ${name}\` resets protected branch \`${name}\`. Refuse.`);
  }

  return branchExists(ctx, repoDirOf(ctx), name)
    ? ask(
        rule,
        `\`${flag} ${name}\` resets the existing branch \`${name}\` and can orphan its commits. Confirm intent.`,
      )
    : null;
};

const mergeDecision = (ctx: HandlerCtx, rule: string, command: string): Decision | null => {
  const dir = repoDirOf(ctx);

  return dir !== null && isCleanTree(ctx.state.probe, dir)
    ? null
    : ask(
        rule,
        `\`${command}\` merges uncommitted changes into the target and can leave conflict markers in them. Commit or save the changes first, or confirm intent.`,
      );
};

const hasOption = (args: readonly string[], ...names: readonly string[]): boolean => {
  const wanted = new Set(names);

  return optionArguments(args).some((argument) => wanted.has(argument.split('=')[0] ?? ''));
};

const isPathLike = (ctx: HandlerCtx, dir: string | null, operand: string): boolean => {
  if (PATHSPEC_MAGIC.test(operand) || operand === '.' || operand.startsWith('./')) {
    return true;
  }

  if (dir === null) {
    return false;
  }

  if (existsSync(path.resolve(dir, operand))) {
    return true;
  }

  return (
    ctx.state.probe(dir, ['--literal-pathspecs', 'ls-files', '--error-unmatch', '--', operand])
      ?.status === 0
  );
};

const discardDenial = (rule: string, what: string): Decision =>
  deny(
    rule,
    `\`${what}\` discards uncommitted working-tree changes, and Tripwire could not show that these paths have none. ${SAVE_PATCH_ADVICE}`,
  );

const pathsDiscardNothing = (
  ctx: HandlerCtx,
  treeish: string | null,
  paths: readonly string[],
): boolean => {
  const dir = repoDirOf(ctx);
  const options = optionArguments(ctx.subArgs).filter((argument) => argument.startsWith('-'));
  const side = options.some((argument) => argument === '--ours' || argument === '--theirs');
  const plain = options.every((argument) => side || PLAIN_FLAGS.has(argument));

  if (dir === null || !plain || (side && treeish !== null)) {
    return false;
  }

  if (treeish !== null && !isSafeRevision(treeish)) {
    return false;
  }

  return (
    discardsNothing(ctx.state.probe, dir, { paths, conflictSide: side, source: treeish }) ||
    restoresOnlyTrackedFilesInLinkedWorktree(ctx.state.probe, dir, paths, treeish)
  );
};

// `git checkout <operands>` without `--`: Git reads a first operand that names a
// commit as the target, and every other operand as a path.
const operandDecision = (ctx: HandlerCtx, operands: readonly string[]): Decision | null => {
  const [first] = operands;

  if (first === undefined) {
    return null;
  }

  const dir = repoDirOf(ctx);
  const { probe } = ctx.state;
  const isRevision = dir !== null && isSafeRevision(first) && commitOf(probe, dir, first) !== null;
  const pathLike = isPathLike(ctx, dir, first);

  if (operands.length === 1 && (!pathLike || isRevision)) {
    return null;
  }

  const [treeish, paths] = isRevision && !pathLike ? [first, operands.slice(1)] : [null, operands];

  return pathsDiscardNothing(ctx, treeish, paths)
    ? null
    : discardDenial('git-checkout-discard', 'git checkout <path>');
};

const handleCheckout: Handler = (ctx) => {
  const { subArgs } = ctx;

  if (hasShortOption(optionArguments(subArgs), 'f', 'bB') || hasOption(subArgs, '--force')) {
    return deny(
      'git-checkout-force',
      '`git checkout -f` overwrites the working tree without preserving uncommitted changes. Refuse.',
    );
  }

  const reset = resetBranchDecision(
    ctx,
    forcedBranchName(optionArguments(subArgs), 'B', null),
    'git-checkout-reset-branch',
    'git checkout -B',
  );

  if (reset !== null) {
    return reset;
  }

  if (hasShortOption(optionArguments(subArgs), 'm', 'bB') || hasOption(subArgs, '--merge')) {
    const merge = mergeDecision(ctx, 'git-checkout-merge', 'git checkout -m');

    if (merge !== null) {
      return merge;
    }
  }

  if (hasOption(subArgs, '--pathspec-from-file')) {
    return discardDenial('git-checkout-discard', 'git checkout --pathspec-from-file');
  }

  const { operands, separated, tail } = checkoutOperands(subArgs);

  if (separated) {
    const treeish = operands.length === 1 ? (operands[0] ?? null) : null;

    return operands.length <= 1 && pathsDiscardNothing(ctx, treeish, tail)
      ? allow('bash-git')
      : discardDenial('git-checkout-discard', 'git checkout -- <path>');
  }

  if (hasShortOption(optionArguments(subArgs), 'b', 'bB') || hasOption(subArgs, '--orphan')) {
    return allow('bash-git');
  }

  return operandDecision(ctx, operands) ?? allow('bash-git');
};

const handleSwitch: Handler = (ctx) => {
  const args = optionArguments(ctx.subArgs);

  if (hasShortOption(args, 'f', 'cC') || hasOption(args, '--force', '--discard-changes')) {
    return deny(
      'git-switch-force',
      '`git switch -f / --discard-changes` throws away uncommitted working-tree changes. Refuse.',
    );
  }

  const reset = resetBranchDecision(
    ctx,
    forcedBranchName(args, 'C', '--force-create'),
    'git-switch-reset-branch',
    'git switch -C',
  );

  if (reset !== null) {
    return reset;
  }

  if (hasShortOption(args, 'm', 'cC') || hasOption(args, '--merge')) {
    return mergeDecision(ctx, 'git-switch-merge', 'git switch -m') ?? allow('bash-git');
  }

  return allow('bash-git');
};

export { branchExists, handleCheckout, handleSwitch, isPathLike };
