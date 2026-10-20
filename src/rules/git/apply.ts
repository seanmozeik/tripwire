import { existsSync, statSync } from 'node:fs';

import { type Decision, allow, ask } from '../../lib/decision';
import {
  type Probe,
  type ProbeResult,
  isCleanTree,
  isLiteralPath,
  isSafeRevision,
  pathHasNoChange,
  toplevel,
} from '../../lib/git-state';
import { unsafeInvocationSetting } from '../git-environment';
import { type GitInvocation, type Handler, type HandlerCtx, has, repoDirOf } from './context';
import { hasShortOption } from './option-match';
import { applyOnlyReports, patchesAreKnown, resolveOperand } from './patch-ledger';

// `git apply` writes the working tree. A patch that `git apply --check` accepts in the current
// tree applies without conflict markers, and a reverse of a checked patch removes exactly its
// hunks. The check runs without a shell, writes nothing, and reads the patch from a file or from
// the Git command that feeds it through a pipe.

const REWRITING_FLAGS: ReadonlySet<string> = new Set([
  '--reverse',
  '--index',
  '--3way',
  '--reject',
]);

const CONFLICT_FLAGS: ReadonlySet<string> = new Set(['--index', '--3way', '--reject']);

// Flags that change which hunks apply, or how, but never where a file lands or which program runs.
const CHECKABLE_FLAG =
  /^(?:-[Rv]+|--reverse|--index|--binary|--verbose|--recount|--ignore-whitespace|--ignore-space-change|--allow-empty|--inaccurate-eof|--whitespace=(?:nowarn|warn|fix|error|error-all)|-p\d+|-C\d+)$/u;

const REVERSE_FLAG = /^(?:-R+|--reverse)$/u;

// Flags that make `numstat` read the patch differently from the apply. The others only change
// how many leading path components Git strips.
const STRIP_FLAG = /^(?:-p\d+)$/u;

const MAX_TOUCHED = 50;

const checkableFlags = (flags: readonly string[]): readonly string[] | null => {
  const named = flags.filter((flag) => flag !== '-');

  return named.every((flag) => CHECKABLE_FLAG.test(flag)) ? named : null;
};

interface PatchSource {
  /** Absolute patch file, or null when the patch arrives on standard input. */
  readonly file: string | null;
}

const PRODUCER_OPTION =
  /^(?:-p|--patch|--binary|--full-index|--no-color|--cached|--staged|--no-ext-diff|--no-textconv|--format=|-U\d+|--unified=\d+|-M|--find-renames)$/u;

const safeRevisionRange = (value: string): boolean =>
  value.split(/\.{2,3}/u).every((part) => part === '' || isSafeRevision(part)) &&
  !value.startsWith('-');

// `git show` and `git diff` write only to standard output, so the same arguments can run here to
// read the patch. The accepted arguments exclude options that name an output file, a program,
// or another repository.
const producerPatchArguments = (producer: GitInvocation): readonly string[] | null => {
  if (
    !['show', 'diff'].includes(producer.subcommand) ||
    producer.repoDir === null ||
    producer.words.some((word) => word.kind === 'dynamic') ||
    unsafeInvocationSetting(producer) !== null
  ) {
    return null;
  }

  const separator = producer.subArgs.indexOf('--');
  const before = separator === -1 ? producer.subArgs : producer.subArgs.slice(0, separator);
  const after = separator === -1 ? [] : producer.subArgs.slice(separator + 1);

  const argumentsAreSafe =
    before.every((argument) =>
      argument.startsWith('-') ? PRODUCER_OPTION.test(argument) : safeRevisionRange(argument),
    ) &&
    after.length <= 25 &&
    after.every((file) => isLiteralPath(file));

  return argumentsAreSafe ? producer.subArgs : null;
};

const producerPatch = (ctx: HandlerCtx): string | null => {
  const producer = ctx.invocation.stdinProducer;

  if (producer === undefined || producer === null || producer.repoDir === null) {
    return null;
  }

  const patchArguments = producerPatchArguments(producer);

  if (patchArguments === null || !ctx.state.stable) {
    return null;
  }

  const result = ctx.state.probe(producer.repoDir, [
    producer.subcommand,
    '--no-ext-diff',
    '--no-textconv',
    '--no-color',
    ...patchArguments,
  ]);

  return result?.status === 0 && result.stdout !== '' ? result.stdout : null;
};

const readsStandardInput = (ctx: HandlerCtx): boolean =>
  ctx.positional.length === 0 || ctx.positional.includes('/dev/stdin') || ctx.flags.includes('-');

const isReadableFile = (file: string): boolean => {
  try {
    return existsSync(file) && statSync(file).isFile();
  } catch {
    return false;
  }
};

const patchSources = (ctx: HandlerCtx, dir: string): readonly PatchSource[] | null => {
  if (readsStandardInput(ctx)) {
    return ctx.positional.some((operand) => operand !== '/dev/stdin') ? null : [{ file: null }];
  }

  const files = ctx.positional.map((operand) => resolveOperand(dir, operand));

  return files.every((file) => file !== null && isReadableFile(file))
    ? files.map((file) => ({ file }))
    : null;
};

const runProbe = (
  probe: Probe,
  dir: string,
  leading: readonly string[],
  source: PatchSource,
  patch: string | null,
): ProbeResult | null => {
  if (source.file !== null) {
    return probe(dir, ['apply', ...leading, '--', source.file]);
  }

  return patch === null ? null : probe(dir, ['apply', ...leading], patch);
};

const runApply = (
  probe: Probe,
  dir: string,
  leading: readonly string[],
  source: PatchSource,
  patch: string | null,
): number | null => runProbe(probe, dir, leading, source, patch)?.status ?? null;

// A `numstat -z` record is `<added>\t<deleted>\t<path>`. A rename leaves the path empty and lists
// the old and new paths as the next two records.
const numstatPaths = (output: string): readonly string[] | null => {
  const fields = output.split('\0');
  const paths: string[] = [];

  if (fields.at(-1) === '') {
    fields.pop();
  }

  for (let index = 0; index < fields.length; index += 1) {
    const columns = (fields[index] ?? '').split('\t');
    const file = columns.at(2);

    if (file === undefined) {
      return null;
    }

    if (file === '') {
      paths.push(fields[index + 1] ?? '', fields[index + 2] ?? '');
      index += 2;
    } else {
      paths.push(file);
    }
  }

  return paths.every((file) => file !== '') ? paths : null;
};

// Repository-relative paths that a patch changes, or null when Git cannot list them.
const touchedFiles = (
  probe: Probe,
  dir: string,
  flags: readonly string[],
  source: PatchSource,
  patch: string | null,
): readonly string[] | null => {
  const leading = ['--numstat', '-z', ...flags.filter((flag) => STRIP_FLAG.test(flag))];

  const result = runProbe(probe, dir, leading, source, patch);

  if (result?.status !== 0) {
    return null;
  }

  const paths = numstatPaths(result.stdout);

  return paths !== null && paths.length > 0 && paths.length <= MAX_TOUCHED ? paths : null;
};

const filesAreUnchanged = (probe: Probe, dir: string, paths: readonly string[]): boolean => {
  const top = toplevel(probe, dir);

  return top !== null && paths.every((file) => pathHasNoChange(probe, top, file));
};

// True when `git apply --check` accepts each patch with the submitted flags and, unless the command
// only reverses patches, none of the files it changes has uncommitted edits.
const checkedPatchIsSafe = (ctx: HandlerCtx): boolean => {
  const dir = repoDirOf(ctx);
  const flags = dir === null ? null : checkableFlags(ctx.flags);

  if (dir === null || flags === null) {
    return false;
  }

  const sources = patchSources(ctx, dir);

  if (sources === null || sources.length === 0) {
    return false;
  }

  const patch = sources.some((source) => source.file === null) ? producerPatch(ctx) : null;

  const { probe } = ctx.state;
  const reverseOnly = flags.length > 0 && flags.every((flag) => REVERSE_FLAG.test(flag));

  return sources.every((source) => {
    if (runApply(probe, dir, ['--check', ...flags], source, patch) !== 0) {
      return false;
    }

    if (reverseOnly) {
      return true;
    }

    const touched = touchedFiles(probe, dir, flags, source, patch);

    return touched !== null && filesAreUnchanged(probe, dir, touched);
  });
};

// `git apply -R / --index / --3way / --reject` writes over local edits or leaves conflict markers in
// them. It is safe on a clean tracked tree. A plain reverse of a patch that this program saved from
// `git diff`, or that `git apply --check` accepts, is also safe: the patch undoes the removal, and a
// checked patch applies without conflicts. A checked `--index` apply is safe when the files it
// changes have no uncommitted edits.
const applyTouchesDirtyTree = (ctx: HandlerCtx): Decision | null => {
  const rewrites =
    hasShortOption(ctx.flags, 'R3') || ctx.flags.some((flag) => REWRITING_FLAGS.has(flag));

  if (!rewrites || applyOnlyReports(ctx.flags)) {
    return null;
  }

  const conflicts =
    hasShortOption(ctx.flags, '3') || ctx.flags.some((flag) => CONFLICT_FLAGS.has(flag));

  // `--index` fails when the index and the file differ, so a checked `--index` apply leaves no
  // conflict markers. Only `--3way` and `--reject` can.
  const leavesMarkers = hasShortOption(ctx.flags, '3') || has(ctx.flags, '--3way', '--reject');

  if (
    (!conflicts &&
      patchesAreKnown(ctx.state.patches, ctx.invocation.repoDir, ctx.flags, ctx.positional)) ||
    (!leavesMarkers && checkedPatchIsSafe(ctx))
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

const handleApply: Handler = (ctx) => {
  const { positional, flags } = ctx;

  const unsafe = flags.some(
    (flag) =>
      flag === '--unsafe-paths' || flag === '--directory' || flag.startsWith('--directory='),
  );

  const patchFiles = positional.filter((file) => file !== '/dev/stdin');
  const readsStdin = readsStandardInput(ctx);

  const standardInputIsChecked =
    readsStdin && !unsafe && patchFiles.length === 0 && checkedPatchIsSafe(ctx);

  if (
    unsafe ||
    (readsStdin && !standardInputIsChecked) ||
    (!readsStdin && patchFiles.length === 0)
  ) {
    return ask(
      'git-apply',
      '`git apply` writes the working tree. Pass a literal patch file path and avoid `--unsafe-paths`, `--directory`, and stdin, or confirm intent. `git apply -R <patch-file>` reverses a saved patch, and `git show <commit> | git apply -R` works when the patch reverses cleanly.',
    );
  }

  return standardInputIsChecked
    ? allow('bash-git')
    : (applyTouchesDirtyTree(ctx) ?? allow('bash-git'));
};

export { applyTouchesDirtyTree, handleApply };
