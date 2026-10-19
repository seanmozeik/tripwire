import path from 'node:path';

import type { ShellInvocation } from '../../lib/bash';
import { hasShortOption } from './option-match';

// Patch files that earlier commands of the same shell program saved or checked. A patch that this
// program wrote from `git diff` holds the changes that `git apply -R` removes, so the removal can
// be undone with `git apply`. A patch that an earlier `git apply --check` accepted in the same
// direction applies cleanly, so it cannot leave conflict markers.

interface PatchLedger {
  /** Absolute paths written from `git diff`, `git show` or `git format-patch --stdout`. */
  readonly saved: Set<string>;
  /** `<direction>:<absolute path>` of patches that `git apply --check` accepted. */
  readonly checked: Set<string>;
}

const createPatchLedger = (): PatchLedger => ({ saved: new Set(), checked: new Set() });

const READ_ONLY_APPLY: ReadonlySet<string> = new Set([
  '--check',
  '--stat',
  '--numstat',
  '--summary',
]);

const patchProducer = (subcommand: string, subArgs: readonly string[]): boolean =>
  subcommand === 'diff' ||
  subcommand === 'show' ||
  (subcommand === 'format-patch' && subArgs.includes('--stdout'));

const isReverse = (flags: readonly string[]): boolean =>
  hasShortOption(flags, 'R') || flags.includes('--reverse');

/** True when `git apply` only reports on the patch and writes nothing. */
const applyOnlyReports = (flags: readonly string[]): boolean =>
  flags.some((flag) => READ_ONLY_APPLY.has(flag)) && !flags.includes('--apply');

const resolveOperand = (base: string | null, operand: string): string | null => {
  if (operand === '' || operand === '-') {
    return null;
  }

  if (path.isAbsolute(operand)) {
    return path.normalize(operand);
  }

  return base === null ? null : path.resolve(base, operand);
};

interface RecordedCommand {
  readonly seg: ShellInvocation;
  readonly subcommand: string;
  readonly subArgs: readonly string[];
  readonly flags: readonly string[];
  readonly positional: readonly string[];
  readonly repoDir: string | null;
}

/** Notes the patch files that a command saves or accepts, after the command is allowed. */
const recordPatches = (ledger: PatchLedger, command: RecordedCommand): void => {
  const { seg, subcommand, subArgs } = command;

  if (patchProducer(subcommand, subArgs)) {
    for (const redirect of seg.redirects) {
      const target = redirect.target.kind === 'literal' ? redirect.target.value : '';

      const resolved =
        redirect.op === '>' || redirect.op === '>>' ? resolveOperand(seg.cwd, target) : null;

      if (resolved !== null) {
        ledger.saved.add(resolved);
      }
    }
  }

  if (subcommand === 'apply' && applyOnlyReports(command.flags)) {
    const direction = isReverse(command.flags) ? 'R' : 'F';

    for (const operand of command.positional) {
      const resolved = resolveOperand(command.repoDir, operand);

      if (resolved !== null) {
        ledger.checked.add(`${direction}:${resolved}`);
      }
    }
  }
};

/** True when every patch operand was saved, or checked in the same direction, by this program. */
const patchesAreKnown = (
  ledger: PatchLedger,
  repoDir: string | null,
  flags: readonly string[],
  operands: readonly string[],
): boolean => {
  const direction = isReverse(flags) ? 'R' : 'F';

  return (
    operands.length > 0 &&
    operands.every((operand) => {
      const resolved = resolveOperand(repoDir, operand);

      return (
        resolved !== null &&
        (ledger.saved.has(resolved) || ledger.checked.has(`${direction}:${resolved}`))
      );
    })
  );
};

export type { PatchLedger };

export { applyOnlyReports, createPatchLedger, patchesAreKnown, recordPatches, resolveOperand };
