// Git accepts any unique prefix of a long option, so `git clean --for` runs
// `--force` and `git reset --ha` runs `--hard`. Rules compare exact spellings,
// so the dispatcher expands each prefix to the full option name first.
//
// An ambiguous prefix makes Git fail. When such a prefix matches a dangerous
// option, the dangerous option wins: Git then does nothing, and the stricter
// reading costs nothing.

interface OptionTable {
  readonly options: readonly string[];
  readonly names: ReadonlySet<string>;
  readonly dangerous: ReadonlySet<string>;
}

const table = (options: string, dangerous: string): OptionTable => ({
  options: options.split(' '),
  names: new Set(options.split(' ')),
  dangerous: new Set(dangerous.split(' ')),
});

const OPTION_TABLES: ReadonlyMap<string, OptionTable> = new Map([
  [
    'format-patch',
    table(
      'output output-directory stdout cover-letter numbered signoff attach inline thread subject-prefix rfc quiet',
      'output output-directory',
    ),
  ],
  ['symbolic-ref', table('delete quiet short recurse no-recurse', 'delete')],
  ['clean', table('force dry-run interactive quiet exclude', 'force')],
  [
    'checkout',
    table(
      'quiet progress no-progress force ours theirs merge conflict patch detach track no-track orphan ignore-skip-worktree-bits overwrite-ignore no-overwrite-ignore recurse-submodules no-recurse-submodules overlay no-overlay pathspec-from-file pathspec-file-nul guess no-guess ignore-other-worktrees',
      'force ours theirs merge pathspec-from-file',
    ),
  ],
  [
    'switch',
    table(
      'create force-create detach guess no-guess force discard-changes merge conflict quiet progress no-progress track no-track orphan ignore-other-worktrees recurse-submodules no-recurse-submodules',
      'discard-changes force force-create merge',
    ),
  ],
  [
    'restore',
    table(
      'source patch worktree staged quiet progress no-progress ours theirs merge conflict ignore-unmerged overlay no-overlay pathspec-from-file pathspec-file-nul recurse-submodules no-recurse-submodules',
      'pathspec-from-file source worktree ours theirs',
    ),
  ],
  [
    'reset',
    table(
      'soft mixed hard merge keep quiet patch pathspec-from-file pathspec-file-nul recurse-submodules no-recurse-submodules refresh no-refresh',
      'hard',
    ),
  ],
  [
    'branch',
    table(
      'force delete move copy list create-reflog track no-track set-upstream-to unset-upstream color no-color remotes all verbose quiet abbrev no-abbrev column no-column sort contains no-contains merged no-merged points-at format show-current edit-description ignore-case omit-empty',
      'force delete move copy',
    ),
  ],
  [
    'push',
    table(
      'force force-with-lease force-if-includes no-force-if-includes delete mirror all branches tags prune follow-tags no-follow-tags set-upstream dry-run porcelain thin no-thin verbose quiet receive-pack exec repo push-option atomic signed progress verify no-verify recurse-submodules',
      'force force-with-lease delete mirror all',
    ),
  ],
  [
    'tag',
    table(
      'delete force list annotate sign local-user verify message file contains points-at merged no-merged sort format cleanup column no-column create-reflog color ignore-case edit',
      'delete force',
    ),
  ],
  [
    'apply',
    table(
      'reverse index cached 3way reject check stat numstat summary apply directory include exclude unsafe-paths whitespace ignore-space-change ignore-whitespace inaccurate-eof verbose quiet recount intent-to-add allow-empty no-add binary build-fake-ancestor',
      'reverse index 3way reject directory unsafe-paths include exclude apply',
    ),
  ],
  [
    'gc',
    table(
      'aggressive auto cruft max-cruft-size prune no-prune quiet force keep-largest-pack detach no-detach',
      'prune aggressive',
    ),
  ],
]);

const expand = (argument: string, entry: OptionTable): string => {
  const equals = argument.indexOf('=');
  const name = equals === -1 ? argument : argument.slice(0, equals);
  const rest = equals === -1 ? '' : argument.slice(equals);
  const bare = name.slice(2);

  if (bare === '' || entry.names.has(bare)) {
    return argument;
  }

  const candidates = entry.options.filter((option) => option.startsWith(bare));

  // Git rejects an ambiguous prefix. Read it as the shortest dangerous option.
  const chosen =
    candidates.length === 1
      ? candidates[0]
      : candidates
          .filter((option) => entry.dangerous.has(option))
          .toSorted((left, right) => left.length - right.length)[0];

  return chosen === undefined ? argument : `--${chosen}${rest}`;
};

/** Expands unique long-option prefixes in the arguments that precede `--`. */
const expandLongOptions = (subcommand: string, args: readonly string[]): readonly string[] => {
  const entry = OPTION_TABLES.get(subcommand);

  if (entry === undefined) {
    return args;
  }

  const separator = args.indexOf('--');
  const options = separator === -1 ? args : args.slice(0, separator);
  const tail = separator === -1 ? [] : args.slice(separator);

  return [
    ...options.map((argument) =>
      argument.startsWith('--') && argument.length > 2 ? expand(argument, entry) : argument,
    ),
    ...tail,
  ];
};

export { expandLongOptions };
