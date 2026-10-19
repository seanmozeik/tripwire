import { existsSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation, ShellProgram, ShellWord } from '../lib/bash';
import type { GitConfig } from '../lib/config';
import { type Decision, allow, ask, deny, merge, warn } from '../lib/decision';
import {
  DEFAULT_TEMP_ROOTS,
  type Probe,
  commitOf,
  containingRefs,
  createGitProbe,
  currentBranchRef,
  discardsNothing,
  headCommit,
  isAncestor,
  isCleanTree,
  isSafeRevision,
  isUnderTemp,
  out,
  reachableFromRemote,
  realOrSelf,
  shortBranch,
  toplevel,
  untrackedCollision,
} from '../lib/git-state';
import { applyRuleAction, type RuleActions } from '../lib/rule-actions';
import { computedPathspecsAreGuarded, GUARD_HINT } from './git-computed-operands';
import { NEUTRAL_EDITOR_VALUES, unsafeInvocationSetting } from './git-environment';
import { BUILT_IN_MERGE_STRATEGIES, parseMergeArguments } from './git-merge-options';
import { parseRebaseArguments } from './git-rebase-options';
import { type AliasLookup, createAliasLookup, splitAliasExpansion } from './git/alias';
import { isCoreCommand } from './git/core-commands';
import { executionDecision } from './git/execution';
import { handleFetch, handlePull } from './git/fetch';

// Git policy separates read operations from destructive worktree, history,
// Branch, push, commit, and configuration changes. Global Git options are
// Removed before subcommand dispatch so `git -C repo reset --hard` receives
// The same decision as `git reset --hard`.

const getProtectedBranches = (config: GitConfig): readonly string[] =>
  config.protectedBranches ?? [];

// Conventional Commits 1.0.0 — type(scope)?(!)?: description
const CONVENTIONAL_RE =
  /^(?<type>feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(?<scope>\([\w./\- ]+\))?!?:\s+\S/u;

const PRE_SUB_FLAG_TAKES_VALUE: ReadonlySet<string> = new Set([
  '-C',
  '-c',
  '--config-env',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
]);

const PRE_SUB_FLAG_NO_VALUE: ReadonlySet<string> = new Set([
  '--bare',
  '--paginate',
  '-p',
  '--no-pager',
  '--no-replace-objects',
  '--literal-pathspecs',
  '--glob-pathspecs',
  '--noglob-pathspecs',
  '--icase-pathspecs',
  '--no-optional-locks',
  '--exec-path',
  '--html-path',
  '--man-path',
  '--info-path',
]);

interface GitInvocation {
  readonly subcommand: string;
  readonly subcommandIndex: number;
  readonly subArgs: readonly string[];
  readonly configOverrides: ReadonlyMap<string, string | null>;
  readonly bindings: ShellInvocation['bindings'];
  readonly words: readonly ShellWord[];
  /** Directory Git runs in after `-C`; null when it cannot be resolved. */
  readonly repoDir: string | null;
  /** Source offset where the Git invocation starts. */
  readonly invocationStart?: number;
}

const addConfigOverride = (
  overrides: Map<string, string | null>,
  assignment: string,
  bindings: ShellInvocation['bindings'],
  fromEnvironment: boolean,
): void => {
  const equals = assignment.indexOf('=');
  const key = (equals === -1 ? assignment : assignment.slice(0, equals)).toLowerCase();
  const value = equals === -1 ? '' : assignment.slice(equals + 1);

  if (!fromEnvironment) {
    overrides.set(key, value);

    return;
  }

  const binding = bindings.get(value);
  overrides.set(key, binding?.kind === 'literal' ? binding.value : null);
};

const READ_ONLY: ReadonlySet<string> = new Set([
  'status',
  'diff',
  'diff-tree',
  'log',
  'show',
  'blame',
  'rev-parse',
  'rev-list',
  'ls-files',
  'ls-tree',
  'cat-file',
  'reflog',
  'describe',
  'shortlog',
  'whatchanged',
  'archive',
  'bundle',
  'fsck',
  'fetch',
  'ls-remote',
  'help',
  'version',
  'grep',
  'name-rev',
  'merge-base',
  'symbolic-ref',
  'check-ignore',
  'count-objects',
  'verify-commit',
  'verify-tag',
]);

const GIT_LOCATION_VARIABLES: ReadonlySet<string> = new Set([
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_COMMON_DIR',
  'GIT_INDEX_FILE',
  'GIT_OBJECT_DIRECTORY',
  'GIT_NAMESPACE',
]);

const resolveRepoDir = (cwd: string | null, chdirs: readonly string[]): string | null => {
  let current = cwd;

  for (const chdir of chdirs) {
    if (chdir === '') {
      return null;
    }

    if (path.isAbsolute(chdir)) {
      current = path.normalize(chdir);
    } else if (current === null) {
      return null;
    } else {
      current = path.resolve(current, chdir);
    }
  }

  return current;
};

// Plumbing and reporting commands that never write the repository, the index,
// or the working tree under the listed argument shapes.
const READ_ONLY_PLUMBING: ReadonlySet<string> = new Set([
  'for-each-ref',
  'merge-tree',
  'cherry',
  'range-diff',
  'patch-id',
  'check-attr',
]);

const APPLY_REPORT_FLAGS = ['--check', '--stat', '--numstat', '--summary'] as const;

// Every output directory a `format-patch` command names. Git uses the last
// one, so the check must cover all of them.
const formatPatchOutputDirectories = (args: readonly string[]): readonly (string | null)[] => {
  const directories: (string | null)[] = [];

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (argument === '-o' || argument === '--output-directory') {
      directories.push(args[index + 1] ?? null);
      index += 1;
    } else if (argument.startsWith('--output-directory=')) {
      directories.push(argument.slice('--output-directory='.length));
    } else if (/^-o./u.test(argument)) {
      directories.push(argument.slice(2));
    }
  }

  return directories;
};

const isReadOnlyPlumbing = (inv: GitInvocation, tempRoots: readonly string[]): boolean => {
  const { subcommand, subArgs } = inv;

  if (READ_ONLY_PLUMBING.has(subcommand)) {
    return true;
  }

  if (subcommand === 'hash-object') {
    return !subArgs.some((argument) => /^-[a-zA-Z]*w[a-zA-Z]*$/u.test(argument));
  }

  if (subcommand === 'apply') {
    return has(subArgs, ...APPLY_REPORT_FLAGS) && !has(subArgs, '--apply');
  }

  if (subcommand === 'format-patch') {
    if (inv.words.some((word) => word.kind === 'dynamic')) {
      return false;
    }

    if (has(subArgs, '--stdout')) {
      return true;
    }

    const directories = formatPatchOutputDirectories(subArgs);
    const { repoDir } = inv;

    if (directories.length !== 1 || repoDir === null) {
      return false;
    }

    return directories.every(
      (directory) => directory !== null && isUnderTemp(path.resolve(repoDir, directory), tempRoots),
    );
  }

  return false;
};

// Directory Git works in: the shell directory moved by each `-C`. An explicit
// repository location (`--git-dir`, `--work-tree`, or a `GIT_DIR` style
// variable) makes the repository unknown.
const repositoryDirectory = (seg: ShellInvocation, tokens: readonly string[]): string | null => {
  if ([...GIT_LOCATION_VARIABLES].some((name) => seg.bindings.has(name))) {
    return null;
  }

  const chdirs: string[] = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? '';

    if (token === '-C') {
      chdirs.push(tokens[index + 1] ?? '');
      index += 1;
    } else if (token === '--git-dir' || token === '--work-tree') {
      return null;
    } else if (token.startsWith('--git-dir=') || token.startsWith('--work-tree=')) {
      return null;
    } else if (token === '-c' || token === '--config-env' || PRE_SUB_FLAG_TAKES_VALUE.has(token)) {
      index += 1;
    } else if (!token.startsWith('-')) {
      break;
    }
  }

  return resolveRepoDir(seg.cwd, chdirs);
};

const parseGit = (seg: ShellInvocation): GitInvocation | null => {
  if (seg.head !== 'git') {
    return null;
  }

  const toks = seg.tokens.slice(1);
  const configOverrides = new Map<string, string | null>();
  let i = 0;

  while (i < toks.length) {
    const t = toks[i];

    if (t === undefined) {
      break;
    }

    if (t === '-c' || t === '--config-env') {
      addConfigOverride(configOverrides, toks[i + 1] ?? '', seg.bindings, t === '--config-env');
      i += 2;
    } else if (t.startsWith('-c') && !t.startsWith('--')) {
      addConfigOverride(configOverrides, t.slice(2), seg.bindings, false);
      i += 1;
    } else if (t.startsWith('--config-env=')) {
      addConfigOverride(configOverrides, t.slice('--config-env='.length), seg.bindings, true);
      i += 1;
    } else if (PRE_SUB_FLAG_TAKES_VALUE.has(t)) {
      i += 2;
    } else if (PRE_SUB_FLAG_NO_VALUE.has(t)) {
      i += 1;
    } else if (
      t.startsWith('--git-dir=') ||
      t.startsWith('--work-tree=') ||
      t.startsWith('--namespace=') ||
      t.startsWith('--super-prefix=') ||
      t.startsWith('--exec-path=')
    ) {
      i += 1;
    } else if (t.startsWith('-')) {
      // Unknown pre-subcommand flag; assume no value, advance.
      i += 1;
    } else {
      return {
        subcommand: t,
        subcommandIndex: i + 1,
        subArgs: toks.slice(i + 1),
        configOverrides,
        bindings: seg.bindings,
        words: seg.words,
        repoDir: repositoryDirectory(seg, toks),
        invocationStart: seg.range.start,
      };
    }
  }

  return null;
};

const messageOf = (subArgs: readonly string[]): string | null => {
  for (let i = 0; i < subArgs.length; i += 1) {
    const t = subArgs[i];

    if (t === undefined) {
      break;
    }

    if (t === '-m' || t === '--message') {
      const raw = subArgs[i + 1];

      return raw ?? null;
    }

    if (t.startsWith('--message=')) {
      return t.slice('--message='.length);
    }

    // Combined short flags like `-am`, `-ma`, `-amS` carry the message
    // In the next positional arg — same as `-m` alone.
    if (/^-[a-zA-Z]*m[a-zA-Z]*$/u.test(t)) {
      const raw = subArgs[i + 1];

      return raw ?? null;
    }
  }

  return null;
};

const protectedBranchHit = (positional: readonly string[], config: GitConfig): string | null => {
  const branches = getProtectedBranches(config);

  for (const arg of positional) {
    for (const p of branches) {
      if (arg === p || arg.endsWith(`:${p}`) || arg.endsWith(`/${p}`)) {
        return p;
      }
    }
  }

  return null;
};

const positionalOf = (subArgs: readonly string[]): string[] =>
  subArgs.filter((a) => !a.startsWith('-'));

const flagsOf = (subArgs: readonly string[]): string[] => subArgs.filter((a) => a.startsWith('-'));

const has = (subArgs: readonly string[], ...needles: readonly string[]): boolean => {
  const argumentSet = new Set(subArgs);

  return needles.some((needle) => argumentSet.has(needle));
};

interface HandlerCtx {
  readonly subcommand: string;
  readonly subArgs: readonly string[];
  readonly flags: readonly string[];
  readonly positional: readonly string[];
  readonly config: GitConfig;
  readonly invocation: GitInvocation;
  readonly state: GitState;
}

// Read-only repository facts for one Git invocation. `stable` is false when an
// earlier command in the same shell program could already have changed the
// repository, so a probe result would describe a stale state.
interface GitState {
  readonly probe: Probe;
  readonly stable: boolean;
  readonly initDirectories: readonly string[];
  readonly tempRoots: readonly string[];
  readonly aliasLookup: AliasLookup;
}

// The probed repository directory, or null when a probe result cannot be
// trusted: an earlier command may have changed the state, or this command
// carries a program-naming setting that could run code or hide a change.
const repoDirOf = (ctx: HandlerCtx): string | null =>
  ctx.state.stable && unsafeInvocationSetting(ctx.invocation) === null
    ? ctx.invocation.repoDir
    : null;

const SAVE_PATCH_ADVICE =
  'Save the change first with `git diff -- <path> > <patch-file>`, then restore. Undo with `git apply <patch-file>`. Do not use `git stash`: the stash is shared by every worktree on this machine.';

type Handler = (ctx: HandlerCtx) => Decision;

const handleConfig: Handler = ({ subArgs, positional }) => {
  if (has(subArgs, '--global', '--system')) {
    return deny(
      'git-config-global',
      'Modifying global / system git config is off-limits — that is your personal identity. Read-only `git config --get` is fine.',
    );
  }

  const isRead = has(subArgs, '--get', '-l', '--list', '--get-all', '--get-regexp');

  if (!isRead && positional.length >= 2) {
    return deny(
      'git-config-write',
      'Local git config writes should be done explicitly. To read a value, use `git config --get <key>`.',
    );
  }

  return allow('bash-git');
};

const handleRm: Handler = ({ subArgs }) => {
  if (has(subArgs, '--cached')) {
    return allow('bash-git');
  }

  return ask(
    'git-rm',
    '`git rm <path>` removes from the index AND the working tree. To untrack-only, use `git rm --cached <path>`. To delete the file separately, use `trash` / `rip`. Confirm intent.',
  );
};

const RESTORE_PLAIN_FLAGS: ReadonlySet<string> = new Set([
  '-q',
  '--quiet',
  '--progress',
  '--no-progress',
  '--overlay',
  '--no-overlay',
  '--ignore-unmerged',
]);

interface RestoreArguments {
  readonly paths: readonly string[];
  readonly side: boolean;
  readonly plain: boolean;
  readonly source: string | null;
}

const parseRestore = (subArgs: readonly string[]): RestoreArguments => {
  const paths: string[] = [];
  let side = false;
  let plain = true;
  let source: string | null = null;

  for (let index = 0; index < subArgs.length; index += 1) {
    const argument = subArgs[index] ?? '';

    if (argument === '--') {
      paths.push(...subArgs.slice(index + 1));
      break;
    }

    if (argument === '-s' || argument === '--source') {
      source = subArgs[index + 1] ?? '';
      index += 1;
    } else if (argument.startsWith('--source=')) {
      source = argument.slice('--source='.length);
    } else if (argument === '--ours' || argument === '--theirs') {
      side = true;
    } else if (
      ['--staged', '-S', '--worktree', '-W'].includes(argument) ||
      RESTORE_PLAIN_FLAGS.has(argument)
    ) {
      // These choose the source, the target, or output only.
    } else if (argument.startsWith('-')) {
      plain = false;
    } else {
      paths.push(argument);
    }
  }

  return { paths, side, plain, source };
};

const handleRestore: Handler = (ctx) => {
  const { subArgs, positional } = ctx;
  const stagedOnly = has(subArgs, '--staged', '-S') && !has(subArgs, '--worktree', '-W');

  if (stagedOnly) {
    return allow('bash-git');
  }

  if (positional.length > 0) {
    const parsed = parseRestore(subArgs);
    const dir = repoDirOf(ctx);

    if (
      parsed.plain &&
      dir !== null &&
      discardsNothing(ctx.state.probe, dir, {
        paths: parsed.paths,
        conflictSide: parsed.side,
        source: parsed.source ?? (has(subArgs, '--staged', '-S') ? 'HEAD' : null),
      })
    ) {
      return allow('bash-git');
    }

    return deny(
      'git-restore-discard',
      `\`git restore <path>\` discards uncommitted changes in the working tree, and Tripwire could not show that these paths have none. ${SAVE_PATCH_ADVICE}`,
    );
  }

  return allow('bash-git');
};

const CHECKOUT_PLAIN_FLAGS: ReadonlySet<string> = new Set([
  '-q',
  '--quiet',
  '--progress',
  '--no-progress',
  '--overlay',
  '--no-overlay',
]);

const checkoutDiscardsNothing = (ctx: HandlerCtx, paths: readonly string[]): boolean => {
  const dir = repoDirOf(ctx);

  if (dir === null) {
    return false;
  }

  const separator = ctx.subArgs.indexOf('--');
  const before = separator === -1 ? ctx.subArgs : ctx.subArgs.slice(0, separator);
  // Without `--`, a lone operand such as `.` is a path, never a revision.
  const treeish = separator === -1 ? [] : before.filter((argument) => !argument.startsWith('-'));
  const optionArgs = before.filter((argument) => argument.startsWith('-'));
  const side = optionArgs.some((argument) => argument === '--ours' || argument === '--theirs');

  const plain = optionArgs.every(
    (argument) =>
      argument === '--ours' || argument === '--theirs' || CHECKOUT_PLAIN_FLAGS.has(argument),
  );

  if (!plain || treeish.length > 1 || (treeish[0] !== undefined && !isSafeRevision(treeish[0]))) {
    return false;
  }

  if (side && treeish.length > 0) {
    return false;
  }

  return discardsNothing(ctx.state.probe, dir, {
    paths,
    conflictSide: side,
    source: treeish[0] ?? null,
  });
};

const handleCheckout: Handler = (ctx) => {
  const { subArgs, positional } = ctx;

  if (has(subArgs, '-b', '-B')) {
    return allow('bash-git');
  }

  if (has(subArgs, '-f', '--force')) {
    return deny(
      'git-checkout-force',
      '`git checkout -f` overwrites the working tree without preserving uncommitted changes. Refuse.',
    );
  }

  const separator = subArgs.indexOf('--');

  if (separator !== -1) {
    if (checkoutDiscardsNothing(ctx, subArgs.slice(separator + 1))) {
      return allow('bash-git');
    }

    return deny(
      'git-checkout-discard',
      `\`git checkout -- <path>\` discards uncommitted working-tree changes, and Tripwire could not show that these paths have none. ${SAVE_PATCH_ADVICE}`,
    );
  }

  const [target] = positional;

  if (
    target !== undefined &&
    positional.length === 1 &&
    (target === '.' || target.startsWith('./'))
  ) {
    if (checkoutDiscardsNothing(ctx, [target])) {
      return allow('bash-git');
    }

    return deny(
      'git-checkout-discard-all',
      `\`git checkout .\` discards ALL uncommitted working-tree changes, and Tripwire could not show that there are none. ${SAVE_PATCH_ADVICE}`,
    );
  }

  return allow('bash-git');
};

const handleApply: Handler = ({ positional, flags }) => {
  const unsafe = flags.some(
    (flag) =>
      flag === '--unsafe-paths' ||
      flag === '--directory' ||
      flag.startsWith('--directory=') ||
      flag === '--include' ||
      flag.startsWith('--include=') ||
      flag.startsWith('--exclude') ||
      flag === '-',
  );

  const patchFiles = positional.filter((file) => file !== '/dev/stdin');
  const readsStdin = positional.length === 0 || positional.includes('/dev/stdin');

  if (unsafe || readsStdin || patchFiles.length === 0) {
    return ask(
      'git-apply',
      '`git apply` writes the working tree. Pass a literal patch file path and avoid `--unsafe-paths`, `--directory`, and stdin, or confirm intent. `git apply -R <patch-file>` reverses a saved patch.',
    );
  }

  return allow('bash-git');
};

const handleSwitch: Handler = ({ subArgs }) => {
  if (has(subArgs, '-f', '--force', '--discard-changes')) {
    return deny(
      'git-switch-force',
      '`git switch -f / --discard-changes` throws away uncommitted working-tree changes. Refuse.',
    );
  }

  return allow('bash-git');
};

// A hard reset loses nothing when the tracked tree is clean and either the
// target is HEAD or the old HEAD stays reachable from another ref.
const resetHardLosesNothing = (ctx: HandlerCtx): boolean => {
  const dir = repoDirOf(ctx);
  const { probe } = ctx.state;

  if (
    dir === null ||
    !ctx.subArgs.every(
      (argument) => argument === '--hard' || argument === '-q' || !argument.startsWith('-'),
    ) ||
    ctx.positional.length > 1 ||
    !isCleanTree(probe, dir)
  ) {
    return false;
  }

  const head = headCommit(probe, dir);

  if (head === null) {
    return false;
  }

  const [target] = ctx.positional;
  const targetCommit = target === undefined ? head : commitOf(probe, dir, target);

  // A hard reset overwrites untracked and ignored files that the target tracks.
  if (targetCommit === null || untrackedCollision(probe, dir, targetCommit)) {
    return false;
  }

  if (targetCommit === head) {
    return true;
  }

  const branch = currentBranchRef(probe, dir);
  const elsewhere = containingRefs(probe, dir, head, ['refs/heads', 'refs/remotes', 'refs/tags']);

  return elsewhere?.some((ref) => ref !== branch) === true;
};

const handleReset: Handler = (ctx) => {
  const { subArgs, flags, positional } = ctx;

  if (has(subArgs, '--hard')) {
    if (resetHardLosesNothing(ctx)) {
      return allow('bash-git');
    }

    return deny(
      'git-reset-hard',
      '`git reset --hard` discards all uncommitted changes AND moves HEAD. Refuse unless the tree is clean and no commit is lost. Save changes first with `git diff > <patch-file>` (not `git stash`, which every worktree shares). If undoing a published commit, `git revert <sha>` is safer.',
    );
  }

  if (has(subArgs, '--keep')) {
    return ask(
      'git-reset-keep',
      '`git reset --keep` resets HEAD but preserves uncommitted local changes. Confirm intent.',
    );
  }

  if (positional.length === 0 && flags.length === 0) {
    return allow('bash-git');
  }

  return ask(
    'git-reset-mixed',
    '`git reset` moves HEAD. Confirm intent — if undoing a commit, `git revert` is usually safer.',
  );
};

const handleClean: Handler = ({ subArgs, flags }) => {
  if (has(subArgs, '-n', '--dry-run') || flags.some((flag) => /^-[a-zA-Z]*n/u.test(flag))) {
    return allow('bash-git');
  }

  if (flags.some((f) => /^-[a-zA-Z]*[df]/u.test(f) || f === '--force')) {
    return deny(
      'git-clean-fd',
      '`git clean -fd` deletes untracked files (often your in-progress work). Refuse — inspect with `git clean -dn` (dry run) first. If genuinely needed, append ` # tripwire-allow: <reason>`.',
    );
  }

  return allow('bash-git');
};

const editorOverride = (invocation: GitInvocation): Decision | null => {
  // An empty value names no program, so it is harmless. Only `true` and `:` are
  // neutral editors, but an empty or hooks-disabling value cannot run anything.
  const hookValues = new Set(['', '/dev/null']);
  const editorValues = new Set([...NEUTRAL_EDITORS, '']);
  const environmentKeys = ['GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'VISUAL', 'EDITOR'];
  const configKeys = ['core.editor', 'sequence.editor', 'core.hookspath'];

  const unsafeEnvironment = environmentKeys.some((key) => {
    const word = invocation.bindings.get(key);

    return word !== undefined && (word.kind !== 'literal' || !editorValues.has(word.value));
  });

  const unsafeConfig = configKeys.some((key) => {
    const value = invocation.configOverrides.get(key) ?? '__unresolved__';
    const safe = key === 'core.hookspath' ? hookValues : editorValues;

    return invocation.configOverrides.has(key) && !safe.has(value);
  });

  const configEnvironment = [...invocation.bindings.keys()].some((key) =>
    /^(?:GIT_CONFIG_PARAMETERS|GIT_CONFIG_COUNT|GIT_CONFIG_(?:KEY|VALUE)_\d+)$/u.test(key),
  );

  return unsafeEnvironment || unsafeConfig || configEnvironment
    ? ask(
        'git-editor-override',
        'This Git invocation overrides an editor or hooks path with an uninspected command. Use `GIT_EDITOR=true` / `GIT_SEQUENCE_EDITOR=true` to suppress editors, or confirm the override.',
      )
    : null;
};

const NEUTRAL_EDITORS = NEUTRAL_EDITOR_VALUES;

const bindingIsNeutral = (invocation: GitInvocation, key: string): boolean => {
  const word = invocation.bindings.get(key);

  return word?.kind === 'literal' && NEUTRAL_EDITORS.has(word.value);
};

const configIsNeutral = (invocation: GitInvocation, key: string): boolean =>
  NEUTRAL_EDITORS.has(invocation.configOverrides.get(key) ?? '__unset__');

const commitCount = (probe: Probe, dir: string, args: readonly string[]): number | null => {
  const value = out(probe, dir, ['rev-list', '--count', ...args]);

  return value === null || !/^\d+$/u.test(value) ? null : Number(value);
};

// An interactive rebase that only autosquashes with the sequence editor
// neutralised is a non-interactive rewrite. It is safe when it rewrites only
// unpushed commits of a branch that is not protected.
const autosquashRewritesOnlyLocal = (
  ctx: HandlerCtx,
  args: ReturnType<typeof parseRebaseArguments>,
): boolean => {
  const dir = repoDirOf(ctx);
  const { probe } = ctx.state;
  const { invocation, subArgs } = ctx;

  if (
    dir === null ||
    !args.autosquash ||
    args.exec ||
    args.operation !== undefined ||
    args.branch !== undefined ||
    has(subArgs, '--root') ||
    !(
      bindingIsNeutral(invocation, 'GIT_SEQUENCE_EDITOR') ||
      configIsNeutral(invocation, 'sequence.editor')
    )
  ) {
    return false;
  }

  const branch = shortBranch(currentBranchRef(probe, dir));

  if (branch === null || getProtectedBranches(ctx.config).includes(branch)) {
    return false;
  }

  const base =
    args.upstream === undefined
      ? out(probe, dir, ['rev-parse', '--verify', '--quiet', '@{upstream}^{commit}'])
      : commitOf(probe, dir, args.upstream);

  if (base === null || base === '') {
    return false;
  }

  const all = commitCount(probe, dir, [`${base}..HEAD`]);
  const local = commitCount(probe, dir, [`${base}..HEAD`, '--not', '--remotes']);

  return all !== null && local !== null && all === local;
};

const handleRebase: Handler = (ctx) => {
  const { subArgs, config, invocation } = ctx;
  const args = parseRebaseArguments(subArgs);

  if (args.interactive && !autosquashRewritesOnlyLocal(ctx, args)) {
    return deny(
      'git-rebase-interactive',
      '`git rebase -i` rewrites history interactively. Refuse — too easy to lose commits in the agent loop. If this is genuinely required, do it manually outside the agent.',
    );
  }

  if (args.exec || invocation.configOverrides.has('rebase.instructionformat')) {
    return ask(
      'git-rebase-exec',
      '`git rebase --exec / -x` and a `rebase.instructionFormat` override can run uninspected shell commands after commits. Run checks separately, or confirm the override before rebasing.',
    );
  }

  const configuredUpdateRefs = invocation.configOverrides.get('rebase.updaterefs');

  const updateRefs =
    args.updateRefs ??
    (invocation.configOverrides.has('rebase.updaterefs') &&
      !new Set(['false', 'no', '0', 'off']).has(configuredUpdateRefs?.toLowerCase() ?? ''));

  if (updateRefs) {
    return ask(
      'git-rebase-update-refs',
      '`git rebase --update-refs` can also rewrite protected branch pointers outside the named targets. Use `--no-update-refs`, or confirm the additional branch updates.',
    );
  }

  const override = editorOverride(invocation);

  if (override !== null) {
    return override;
  }

  if (args.operation !== undefined) {
    return allow('bash-git');
  }

  const targets = [args.upstream, args.onto, args.branch].filter((target) => target !== undefined);
  const hit = protectedBranchHit(targets, config);

  if (hit !== null) {
    return ask(
      'git-rebase-onto-protected',
      `Rebasing onto protected branch \`${hit}\` rewrites history of the current branch. \`git merge ${hit}\` is usually safer. Confirm intent.`,
    );
  }

  return ask(
    'git-rebase',
    '`git rebase` rewrites commit history. `git merge` is usually safer. Confirm intent.',
  );
};

const handleCherryPick: Handler = ({ subArgs, invocation }) => {
  const override = editorOverride(invocation);

  if (override !== null) {
    return override;
  }

  if (has(subArgs, '--abort', '--quit', '--continue', '--skip')) {
    return allow('bash-git');
  }

  return ask(
    'git-cherry-pick',
    '`git cherry-pick` applies commits onto the current branch and can create conflicts. Confirm intent.',
  );
};

// `git merge` reads `pull.twohead` and `pull.octopus` as its default
// Strategy lists when no `-s` option is given.
const MERGE_STRATEGY_CONFIG_KEYS = ['pull.twohead', 'pull.octopus'] as const;

const mergeAutoEdit = (invocation: GitInvocation): boolean => {
  const word = invocation.bindings.get('GIT_MERGE_AUTOEDIT');

  return (
    word !== undefined &&
    (word.kind !== 'literal' || ['true', 'yes', 'on', '1'].includes(word.value.toLowerCase()))
  );
};

const handleMerge: Handler = ({ subArgs, invocation }) => {
  const args = parseMergeArguments(subArgs);

  if (args.edit ?? (!args.message && mergeAutoEdit(invocation))) {
    return deny(
      'git-merge-edit',
      '`git merge -e / --edit` and `GIT_MERGE_AUTOEDIT` open an editor for the merge message, which hangs a non-interactive agent. Use `--no-edit`, or pass the message with `-m "<message>"`.',
    );
  }

  const override = editorOverride(invocation);

  if (override !== null) {
    return override;
  }

  if (args.operation !== undefined) {
    return allow('bash-git');
  }

  const strategies: readonly (string | null)[] =
    args.strategies.length > 0
      ? args.strategies
      : MERGE_STRATEGY_CONFIG_KEYS.flatMap((key) => {
          if (!invocation.configOverrides.has(key)) {
            return [];
          }

          return invocation.configOverrides.get(key)?.split(' ') ?? [null];
        });

  const external = strategies.find(
    (strategy) => strategy === null || !BUILT_IN_MERGE_STRATEGIES.has(strategy),
  );

  if (external !== undefined) {
    const strategy = external === null ? 'from an unresolved environment value' : `\`${external}\``;

    return ask(
      'git-merge-strategy',
      `Merge strategy ${strategy} is not built into Git, so Git runs an external \`git-merge-<strategy>\` program that Tripwire does not inspect. Use a built-in strategy such as \`ort\`, or confirm the program.`,
    );
  }

  if ([...invocation.configOverrides.keys()].some((key) => /^merge\..+\.driver$/u.test(key))) {
    return ask(
      'git-merge-driver',
      'A submitted `merge.<driver>.driver` override runs an uninspected command for each path that selects the driver. Merge without the override, or confirm the command.',
    );
  }

  return ask('git-merge', '`git merge <branch>` may create merge conflicts. Confirm intent.');
};

const hasFixupOrSquash = (subArgs: readonly string[]): boolean =>
  subArgs.some((argument) => /^--(?:fixup|squash)(?:=|$)/u.test(argument));

// A neutral editor only counts when no PATH or HOME override could replace the
// program that `true` names.
const editorNeutralised = (invocation: GitInvocation): boolean =>
  unsafeInvocationSetting(invocation) === null &&
  (bindingIsNeutral(invocation, 'GIT_EDITOR') || configIsNeutral(invocation, 'core.editor'));

const isTempRepository = (ctx: HandlerCtx): boolean => {
  const { repoDir } = ctx.invocation;

  if (repoDir === null || unsafeInvocationSetting(ctx.invocation) !== null) {
    return false;
  }

  if (
    ctx.state.initDirectories.some(
      (created) => repoDir === created || repoDir.startsWith(`${created}${path.sep}`),
    )
  ) {
    return true;
  }

  const top = toplevel(ctx.state.probe, repoDir);

  return top !== null && isUnderTemp(realOrSelf(top), ctx.state.tempRoots);
};

const amendIsLocal = (ctx: HandlerCtx): boolean => {
  const dir = repoDirOf(ctx);
  const { probe } = ctx.state;

  if (dir === null) {
    return false;
  }

  const head = headCommit(probe, dir);
  const branch = shortBranch(currentBranchRef(probe, dir));

  if (head === null || (branch !== null && getProtectedBranches(ctx.config).includes(branch))) {
    return false;
  }

  return reachableFromRemote(probe, dir, head) === false;
};

const handleCommit: Handler = (ctx) => {
  const { subArgs, config, invocation } = ctx;

  if (has(subArgs, '--amend') && !amendIsLocal(ctx)) {
    return deny(
      'git-commit-amend',
      '`git commit --amend` rewrites the last commit. Refuse when it has been pushed (upstream divergence), when the branch is protected, or when Tripwire cannot read the repository state. Amend works on an unpushed commit of an unprotected branch. Otherwise add a new commit, or surface the intent.',
    );
  }

  const override = editorOverride(invocation);

  // The editor override is the only guard on the editor program, so no
  // exemption below may skip it.
  if (override !== null) {
    return override;
  }

  const messageIsGenerated =
    has(subArgs, '--dry-run') || hasFixupOrSquash(subArgs) || isTempRepository(ctx);

  const msg = messageOf(subArgs);
  const hasFile = has(subArgs, '-F', '--file', '-c', '-C', '--reuse-message', '--reedit-message');
  const hasNoEdit = has(subArgs, '--no-edit') || editorNeutralised(invocation);

  if (msg === null && !hasFile && !hasNoEdit && !messageIsGenerated) {
    return deny(
      'git-commit-no-message',
      '`git commit` without `-m "..."` opens an editor and hangs the agent. Use `git commit -m "<conventional message>"`, or neutralise the editor with `GIT_EDITOR=true`.',
    );
  }

  if (
    msg !== null &&
    !messageIsGenerated &&
    config.enforceConventionalCommits === true &&
    !CONVENTIONAL_RE.test(msg)
  ) {
    return deny(
      'git-commit-non-conventional',
      [
        'Commit message must follow Conventional Commits format:',
        '  `<type>(<scope>)?(!)?: <description>`',
        'Allowed types: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert.',
        'Examples:',
        '  `fix(auth): handle expired token refresh`',
        '  `feat: add bash-git rule`',
        '  `chore: bump deps`',
        `Got: ${JSON.stringify(msg)}`,
      ].join('\n'),
    );
  }

  if (has(subArgs, '-a', '--all') || subArgs.some((t) => /^-[a-zA-Z]*a[a-zA-Z]*$/u.test(t))) {
    return ask(
      'git-commit-auto-stage',
      '`git commit -a / --all` auto-stages every tracked change. Explicit `git add <files>` first is usually clearer about what is being committed. Confirm.',
    );
  }

  return allow('bash-git');
};

const handlePush: Handler = ({ subArgs, flags, positional, config }) => {
  if (flags.some((f) => f === '--force' || f === '-f' || f.startsWith('--force-with-lease'))) {
    return deny(
      'git-force-push',
      'Force push is forbidden. If a branch needs to be reset upstream, surface the intent — there is almost always a non-force path.',
    );
  }

  if (has(subArgs, '--delete', '--mirror') || subArgs.some((a) => a.startsWith(':'))) {
    return deny(
      'git-push-delete',
      'Refusing to delete a remote branch via push. If genuinely needed, surface the intent.',
    );
  }

  const hit = protectedBranchHit(positional, config);

  if (hit !== null) {
    return deny(
      'git-push-protected',
      `Refusing to push directly to protected branch \`${hit}\`. Open a PR instead: \`gh pr create\`.`,
    );
  }

  return allow('bash-git');
};

const BRANCH_DELETE_FLAGS = /^(?:-[Ddfq]+|--delete|--force|--quiet)$/u;

// A forced delete loses no commit when each branch tip is reachable from a
// remote-tracking ref, from HEAD, or from a local protected branch.
const branchTipsAreSafe = (ctx: HandlerCtx): boolean => {
  const dir = repoDirOf(ctx);
  const { probe } = ctx.state;

  if (
    dir === null ||
    ctx.positional.length === 0 ||
    !ctx.flags.every((flag) => BRANCH_DELETE_FLAGS.test(flag))
  ) {
    return false;
  }

  const current = shortBranch(currentBranchRef(probe, dir));
  const head = headCommit(probe, dir);

  // Ref lookup folds case on a case-insensitive file system while the name
  // checks below do not, so only a name that equals an existing ref exactly
  // may pass.
  const existing = out(probe, dir, ['for-each-ref', '--format=%(refname)', 'refs/heads']);

  if (existing === null) {
    return false;
  }

  const exactNames = new Set(
    existing
      .split('\n')
      .filter((ref) => ref !== '')
      .map((ref) => ref.slice('refs/heads/'.length)),
  );

  const protectedTips = getProtectedBranches(ctx.config)
    .map((name) => (isSafeRevision(name) ? commitOf(probe, dir, `refs/heads/${name}`) : null))
    .filter((tip) => tip !== null);

  return ctx.positional.every((name) => {
    if (!isSafeRevision(name) || name === current || !exactNames.has(name)) {
      return false;
    }

    const tip = out(probe, dir, [
      'rev-parse',
      '--verify',
      '--quiet',
      `refs/heads/${name}^{commit}`,
    ]);

    if (tip === null || tip === '') {
      return false;
    }

    return (
      reachableFromRemote(probe, dir, tip) === true ||
      (head !== null && isAncestor(probe, dir, tip, head)) ||
      protectedTips.some((protectedTip) => isAncestor(probe, dir, tip, protectedTip))
    );
  });
};

const handleBranch: Handler = (ctx) => {
  const { subArgs, flags, positional, config } = ctx;

  const deleteFlag = flags.find(
    (f) =>
      f === '-D' ||
      f === '-d' ||
      f === '--delete' ||
      /^-[a-zA-Z]*D/u.test(f) ||
      /^-[a-zA-Z]*d/u.test(f),
  );

  if (deleteFlag !== undefined) {
    const targets = positional;
    const branches = new Set(getProtectedBranches(config).map((name) => name.toLowerCase()));
    const hit = targets.find((target) => branches.has(target.toLowerCase()));

    if (hit !== undefined) {
      return deny('git-branch-delete-protected', `Refusing to delete protected branch \`${hit}\`.`);
    }

    if (deleteFlag === '-D' || deleteFlag.includes('D')) {
      if (branchTipsAreSafe(ctx)) {
        return allow('bash-git');
      }

      return deny(
        'git-branch-force-delete',
        `\`git branch -D ${targets.join(' ')}\` force-deletes branches even if unmerged (potential data loss). Tripwire allows it only when every branch tip is already on a remote-tracking ref or merged into HEAD, and the branch is neither checked out nor protected. To delete a merged branch, use \`-d\`. To force, append \` # tripwire-allow: <reason>\`.`,
      );
    }

    return ask(
      'git-branch-delete',
      `\`git branch -d ${targets.join(' ')}\` deletes a branch (merged-only check). Confirm intent.`,
    );
  }

  if (has(subArgs, '-m', '-M', '--move')) {
    return ask('git-branch-move', 'Renaming a branch can confuse pushed remotes. Confirm intent.');
  }

  return allow('bash-git');
};

const handleTag: Handler = ({ subArgs }) => {
  if (has(subArgs, '-d', '--delete')) {
    return deny('git-tag-delete', '`git tag -d` deletes a tag. Refuse — surface intent.');
  }

  return allow('bash-git');
};

const handleStash: Handler = ({ subArgs }) => {
  const sub = subArgs[0] ?? 'push';

  if (sub === 'drop' || sub === 'clear') {
    return deny(
      'git-stash-drop',
      `\`git stash ${sub}\` discards stashed work. Refuse — \`git stash list\` and \`git stash show\` to inspect first.`,
    );
  }

  return allow('bash-git');
};

const handleGc: Handler = ({ flags }) => {
  if (flags.some((f) => f.startsWith('--prune=') || f === '--aggressive')) {
    return deny(
      'git-gc-prune',
      '`git gc --prune=now` / `--aggressive` destroys reflog recovery options. Refuse.',
    );
  }

  return allow('bash-git');
};

const handleRemote: Handler = ({ subArgs }) => {
  const [sub] = subArgs;

  if (
    sub !== undefined &&
    [
      'add',
      'prune',
      'remove',
      'rename',
      'rm',
      'set-branches',
      'set-head',
      'set-url',
      'update',
    ].includes(sub)
  ) {
    return ask(
      'git-remote-mutate',
      `\`git remote ${sub}\` changes which remote you're pushing to. Confirm — accidentally pointing at the wrong remote is high blast-radius.`,
    );
  }

  return allow('bash-git');
};

const handleCheckoutIndex: Handler = ({ subArgs }) => {
  if (has(subArgs, '-f', '--force')) {
    return deny(
      'git-checkout-index-force',
      '`git checkout-index --force` can overwrite working-tree files. Refuse.',
    );
  }

  return ask(
    'git-checkout-index',
    '`git checkout-index` writes files from the index into the working tree. Confirm the target and intent.',
  );
};

const handleSubmoduleOrWorktree: Handler = ({ subcommand, subArgs }) => {
  const sub = subArgs[0] ?? '';
  const mutating = ['add', 'remove', 'rm', 'deinit', 'sync', 'set-url'].includes(sub);

  if (mutating) {
    return ask(
      'git-submodule-worktree-mutate',
      `\`git ${subcommand} ${sub}\` modifies repo structure. Confirm intent.`,
    );
  }

  return allow('bash-git');
};

// Git writes patches to the last `-o` it sees, so a second output directory can
// hide the real destination behind a harmless first one.
const handleFormatPatch: Handler = ({ subArgs, subcommand }) => {
  if (formatPatchOutputDirectories(subArgs).length > 1) {
    return deny(
      'git-format-patch-output',
      '`git format-patch` names more than one output directory, and Git uses the last. Pass one `-o <temporary directory>`, or use `--stdout`.',
    );
  }

  return warn(
    'git-unknown-subcommand',
    `\`git ${subcommand}\` is not classified by tripwire. Allowing — flag if this looks like history-rewriting or data-loss territory.`,
  );
};

const HANDLERS: ReadonlyMap<string, Handler> = new Map<string, Handler>([
  ['config', handleConfig],
  ['add', () => allow('bash-git')],
  ['mv', () => allow('bash-git')],
  ['rm', handleRm],
  ['restore', handleRestore],
  ['checkout', handleCheckout],
  ['switch', handleSwitch],
  ['reset', handleReset],
  ['clean', handleClean],
  ['rebase', handleRebase],
  ['cherry-pick', handleCherryPick],
  ['merge', handleMerge],
  ['commit', handleCommit],
  ['push', handlePush],
  ['pull', ({ subArgs }) => handlePull(subArgs)],
  ['branch', handleBranch],
  ['tag', handleTag],
  ['stash', handleStash],
  [
    'filter-branch',
    ({ subcommand }) =>
      deny('git-filter', `\`git ${subcommand}\` rewrites entire repo history. Refuse.`),
  ],
  [
    'filter-repo',
    ({ subcommand }) =>
      deny('git-filter', `\`git ${subcommand}\` rewrites entire repo history. Refuse.`),
  ],
  ['gc', handleGc],
  [
    'update-ref',
    () =>
      deny(
        'git-update-ref',
        '`git update-ref` directly mutates refs and bypasses normal git operations. Refuse.',
      ),
  ],
  ['remote', handleRemote],
  ['submodule', handleSubmoduleOrWorktree],
  ['worktree', handleSubmoduleOrWorktree],
  ['checkout-index', handleCheckoutIndex],
  ['apply', handleApply],
  ['write-tree', () => allow('bash-git')],
  ['var', () => allow('bash-git')],
  ['format-patch', handleFormatPatch],
  [
    'init',
    ({ subcommand }) =>
      warn(
        `git-${subcommand}`,
        `\`git ${subcommand}\` is allowed but unusual mid-session. Make sure this is what the user asked for.`,
      ),
  ],
  [
    'clone',
    ({ subcommand }) =>
      warn(
        `git-${subcommand}`,
        `\`git ${subcommand}\` is allowed but unusual mid-session. Make sure this is what the user asked for.`,
      ),
  ],
]);

const MAX_ALIAS_DEPTH = 4;

// A name that is not a Git command is a user alias or an external program.
// An alias is classified by running the normal policy on its expansion.
const evalUnknownCommand = (
  inv: GitInvocation,
  config: GitConfig,
  state: GitState,
  depth: number,
): Decision => {
  const name = inv.subcommand;

  if (depth >= MAX_ALIAS_DEPTH || inv.repoDir === null) {
    return deny(
      'git-unknown-subcommand',
      `Tripwire cannot resolve \`git ${name}\`: it is not a Git command, and the alias lookup needs a known repository directory. Run the underlying Git command directly.`,
    );
  }

  const alias = state.aliasLookup(inv.repoDir, name);

  if (alias.kind !== 'alias') {
    return deny(
      'git-unknown-subcommand',
      alias.kind === 'none'
        ? `\`git ${name}\` is not a Git command or an alias, so Git would run an external \`git-${name}\` program that Tripwire does not inspect. Use a built-in Git command.`
        : `Tripwire cannot look up \`git ${name}\`. Run the underlying Git command directly.`,
    );
  }

  const words = alias.expansion.startsWith('!') ? null : splitAliasExpansion(alias.expansion);

  if (words === null || words.length === 0 || (words[0] ?? '').startsWith('-')) {
    return deny(
      'git-alias-shell',
      `The alias \`${name}\` runs a shell command or an expansion that Tripwire cannot classify. Run the underlying Git commands directly.`,
    );
  }

  return evalGit(
    { ...inv, subcommand: words[0] ?? '', subArgs: [...words.slice(1), ...inv.subArgs] },
    config,
    state,
    depth + 1,
  );
};

const evalGit = (inv: GitInvocation, config: GitConfig, state: GitState, depth = 0): Decision => {
  const { subcommand, subArgs } = inv;
  const flags = flagsOf(subArgs);
  const positional = positionalOf(subArgs);

  const gate = executionDecision(inv);

  if (gate !== null) {
    return gate;
  }

  if (!isCoreCommand(subcommand)) {
    return evalUnknownCommand(inv, config, state, depth);
  }

  if (subcommand === 'fetch') {
    return handleFetch(subArgs);
  }

  // ── read-only / inspection ───────────────────────────────────────────
  if (READ_ONLY.has(subcommand) || isReadOnlyPlumbing(inv, state.tempRoots)) {
    if (subcommand === 'reflog' && (subArgs[0] === 'expire' || has(subArgs, '--expire'))) {
      return deny(
        'git-reflog-expire',
        "`git reflog expire` destroys git's recovery history. Refuse — surface the intent.",
      );
    }

    if (subcommand === 'symbolic-ref' && positional.length >= 2) {
      return deny(
        'git-symbolic-ref-write',
        '`git symbolic-ref <name> <ref>` rewrites a symbolic ref. Refuse.',
      );
    }

    return allow('bash-git');
  }

  const handler = HANDLERS.get(subcommand);

  if (handler !== undefined) {
    return handler({ subcommand, subArgs, flags, positional, config, invocation: inv, state });
  }

  return warn(
    'git-unknown-subcommand',
    `\`git ${subcommand}\` is not classified by tripwire. Allowing — flag if this looks like history-rewriting or data-loss territory.`,
  );
};

const isReadOnlyInvocation = (invocation: GitInvocation, tempRoots: readonly string[]): boolean => {
  if (READ_ONLY.has(invocation.subcommand) || isReadOnlyPlumbing(invocation, tempRoots)) {
    return true;
  }

  if (invocation.subcommand === 'branch') {
    const args = invocation.subArgs;

    const readFlags = new Set([
      '--show-current',
      '--list',
      '-l',
      '-v',
      '-vv',
      '-a',
      '-r',
      '--all',
      '--remotes',
      '--verbose',
      '--no-color',
      '--color',
      '--no-column',
      '--column',
    ]);

    const filters = new Set([
      '--contains',
      '--no-contains',
      '--merged',
      '--no-merged',
      '--points-at',
      '--sort',
      '--format',
    ]);

    let listing = args.length === 0;

    for (let index = 0; index < args.length; index += 1) {
      const arg = args[index] ?? '';

      if (readFlags.has(arg) || /^-[avr]+$/u.test(arg)) {
        listing = true;
      } else if (filters.has(arg.split('=')[0] ?? '')) {
        listing = true;

        if (!arg.includes('=') && args[index + 1]?.startsWith('-') === false) {
          index += 1;
        }
      } else if (
        arg.startsWith('-') ||
        !args.some((value) => value === '--list' || value === '-l')
      ) {
        return false;
      }
    }

    return listing;
  }

  if (invocation.subcommand !== 'remote') {
    return false;
  }

  const operation = invocation.subArgs.find((argument) => !argument.startsWith('-'));

  return operation === undefined || operation === 'get-url' || operation === 'show';
};

// Commands that cannot change which commits are pushed, which files are dirty,
// or which refs exist. Anything else makes later state probes stale.
const STABLE_HEADS: ReadonlySet<string> = new Set([
  'cd',
  'pushd',
  'popd',
  'echo',
  'printf',
  'true',
  'false',
  'test',
  '[',
  'pwd',
  'ls',
  'mkdir',
  'mktemp',
]);

// `add` and `commit` write the index and move HEAD, so a later probe would
// describe a stale state: `add` stages untracked files that a hard reset then
// deletes, and `commit` changes which commit a reset would lose.
const STABLE_GIT: ReadonlySet<string> = new Set(['init', 'status']);

// A fetch that prunes or forces can drop a remote-tracking ref that an earlier
// probe counted as proof that a commit is saved.
const fetchKeepsRefs = (args: readonly string[]): boolean =>
  !args.some(
    (argument) =>
      /^--(?:prune|force|update-head-ok|prefetch)/u.test(argument) ||
      /^-[a-zA-Z]*[pf]/u.test(argument) ||
      argument.includes('+') ||
      argument.includes(':'),
  );

const keepsStateStable = (seg: ShellInvocation, inv: GitInvocation | null): boolean => {
  if (seg.redirects.length > 0) {
    return false;
  }

  if (inv === null) {
    return STABLE_HEADS.has(seg.head);
  }

  if (inv.subcommand === 'fetch' && !fetchKeepsRefs(inv.subArgs)) {
    return false;
  }

  return (
    READ_ONLY.has(inv.subcommand) ||
    READ_ONLY_PLUMBING.has(inv.subcommand) ||
    STABLE_GIT.has(inv.subcommand)
  );
};

const INIT_VALUE_FLAGS: ReadonlySet<string> = new Set(['-b', '--initial-branch']);

const createdByInit = (inv: GitInvocation): string | null => {
  if (inv.subcommand !== 'init' || inv.repoDir === null) {
    return null;
  }

  const operands: string[] = [];

  for (let index = 0; index < inv.subArgs.length; index += 1) {
    const argument = inv.subArgs[index] ?? '';

    if (INIT_VALUE_FLAGS.has(argument)) {
      index += 1;
    } else if (argument.startsWith('--') && !argument.includes('=') && argument !== '--bare') {
      if (!['--quiet'].includes(argument)) {
        return null;
      }
    } else if (!argument.startsWith('-')) {
      operands.push(argument);
    }
  }

  if (operands.length > 1) {
    return null;
  }

  return path.resolve(inv.repoDir, operands[0] ?? '.');
};

// A repository counts as freshly created only when its directory did not exist
// before the command and its real location is under a temporary root.
// Otherwise `git init .` in an existing directory would waive the commit gate.
const freshTempDirectory = (inv: GitInvocation, tempRoots: readonly string[]): string | null => {
  const created = createdByInit(inv);

  return created !== null && !existsSync(created) && isUnderTemp(created, tempRoots)
    ? created
    : null;
};

interface GitRuleOptions {
  /** Replaces the Git probe, for tests. */
  readonly probe?: Probe;
  /** Replaces the temporary-directory roots, for tests. */
  readonly tempRoots?: readonly string[];
  /** Replaces the alias lookup, for tests. */
  readonly aliasLookup?: AliasLookup;
}

const denyDynamicGit = (
  seg: ShellInvocation,
  inv: GitInvocation,
  tempRoots: readonly string[],
): Decision | null => {
  if (seg.words[inv.subcommandIndex]?.kind === 'dynamic') {
    return deny(
      'git-dynamic-subcommand',
      'Tripwire cannot classify a Git subcommand that is computed at runtime.',
    );
  }

  const needsProof =
    !isReadOnlyInvocation(inv, tempRoots) ||
    (inv.subcommand === 'branch' &&
      seg.words.slice(inv.subcommandIndex + 1).some((word) => word.kind === 'dynamic')) ||
    inv.subcommand === 'reflog' ||
    inv.subcommand === 'symbolic-ref';

  if (
    needsProof &&
    seg.words.slice(1).some((word) => word.kind === 'dynamic') &&
    !computedPathspecsAreGuarded(seg, inv.subcommand, inv.subcommandIndex)
  ) {
    return deny(
      'git-dynamic-mutation',
      `Tripwire cannot prove that computed arguments to \`git ${inv.subcommand}\` preserve Git safety policy.${
        inv.subcommand === 'add' || inv.subcommand === 'mv' ? ` ${GUARD_HINT}` : ''
      }`,
    );
  }

  return null;
};

const bashGit = (
  program: ShellProgram,
  config: GitConfig,
  ruleActions: RuleActions = {},
  options: GitRuleOptions = {},
): Decision => {
  let advisory = allow('bash-git');
  const probe = options.probe ?? createGitProbe();
  const tempRoots = options.tempRoots ?? DEFAULT_TEMP_ROOTS;
  const aliasLookup = options.aliasLookup ?? createAliasLookup();
  const initDirectories: string[] = [];
  let stable = true;

  for (const seg of program.invocations) {
    const inv = parseGit(seg);

    if (inv !== null) {
      const dynamicDenial = denyDynamicGit(seg, inv, tempRoots);

      if (dynamicDenial !== null) {
        return dynamicDenial;
      }

      const state: GitState = { probe, stable, initDirectories, tempRoots, aliasLookup };
      const decision = applyRuleAction(evalGit(inv, config, state), ruleActions);

      if (decision.kind === 'warn') {
        advisory = merge([advisory, decision]);
      } else if (decision.kind !== 'allow') {
        return decision;
      }

      const created = freshTempDirectory(inv, tempRoots);

      if (created !== null) {
        initDirectories.push(created);
      }
    }

    stable &&= keepsStateStable(seg, inv);
  }

  return advisory;
};

export type { GitRuleOptions };

export { bashGit };
