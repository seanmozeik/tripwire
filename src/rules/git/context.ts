import type { ShellInvocation, ShellWord } from '../../lib/bash';
import type { GitConfig } from '../../lib/config';
import type { Decision } from '../../lib/decision';
import type { Probe } from '../../lib/git-state';
import { unsafeInvocationSetting } from '../git-environment';
import type { AliasLookup } from './alias';
import type { PatchLedger } from './patch-ledger';

// Shared shapes for the Git rule and its per-command handlers.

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
  /** The Git command that feeds this one through a pipe, when the previous stage is one. */
  readonly stdinProducer?: GitInvocation | null;
}

// Read-only repository facts for one Git invocation. `stable` is false when an
// earlier command in the same shell program could already have changed the
// repository, so a probe result would describe a stale state.
interface GitState {
  readonly probe: Probe;
  readonly stable: boolean;
  /**
   * False when an earlier command could have moved HEAD, a branch, or a remote-tracking ref.
   * Staging and file changes keep it true, because they cannot change which commits are pushed.
   */
  readonly refsStable: boolean;
  readonly initDirectories: readonly string[];
  readonly tempRoots: readonly string[];
  readonly aliasLookup: AliasLookup;
  /** Patch files that earlier commands of the same program saved or checked. */
  readonly patches: PatchLedger;
}

interface HandlerCtx {
  readonly subcommand: string;
  readonly subArgs: readonly string[];
  readonly flags: readonly string[];
  readonly positional: readonly string[];
  readonly config: GitConfig;
  readonly invocation: GitInvocation;
  readonly state: GitState;
}

type Handler = (ctx: HandlerCtx) => Decision;

const getProtectedBranches = (config: GitConfig): readonly string[] =>
  config.protectedBranches ?? [];

const positionalOf = (subArgs: readonly string[]): string[] =>
  subArgs.filter((a) => !a.startsWith('-'));

const flagsOf = (subArgs: readonly string[]): string[] => subArgs.filter((a) => a.startsWith('-'));

const has = (subArgs: readonly string[], ...needles: readonly string[]): boolean => {
  const argumentSet = new Set(subArgs);

  return needles.some((needle) => argumentSet.has(needle));
};

// The probed repository directory, or null when a probe result cannot be
// trusted: an earlier command may have changed the state, or this command
// carries a program-naming setting that could run code or hide a change.
const repoDirOf = (ctx: HandlerCtx): string | null =>
  ctx.state.stable && unsafeInvocationSetting(ctx.invocation) === null
    ? ctx.invocation.repoDir
    : null;

// Like `repoDirOf` for checks that read only refs and the remote-tracking refs.
const refDirOf = (ctx: HandlerCtx): string | null =>
  ctx.state.refsStable && unsafeInvocationSetting(ctx.invocation) === null
    ? ctx.invocation.repoDir
    : null;

const SAVE_PATCH_ADVICE =
  'Save the change first with `git diff -- <path> > <patch-file>`, then restore. Undo with `git apply <patch-file>`. Do not use `git stash`: the stash is shared by every worktree on this machine.';

export type { GitInvocation, GitState, Handler, HandlerCtx };

export { flagsOf, getProtectedBranches, has, positionalOf, refDirOf, repoDirOf, SAVE_PATCH_ADVICE };
