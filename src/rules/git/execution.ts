import type { ShellWord } from '../../lib/bash';
import { type Decision, ask, deny } from '../../lib/decision';
import { NEUTRAL_EDITOR_VALUES, harmlessEverywhere, unsafeAnySetting } from '../git-environment';
import { hasExactOption, hasLongOption, hasShortOption, optionArguments } from './option-match';

// Gate that every Git invocation passes before a subcommand rule runs. Git can
// run a program or write a file through a `-c` key, an environment variable, an
// editor, a transport helper, or a subcommand option, even for a command that
// looks harmless (`git status` with `-c core.fsmonitor=<program>`).

interface ExecutionInput {
  readonly subcommand: string;
  readonly subcommandIndex: number;
  readonly subArgs: readonly string[];
  readonly configOverrides: ReadonlyMap<string, string | null>;
  readonly bindings: ReadonlyMap<string, ShellWord>;
  readonly words: readonly ShellWord[];
  /** Source offset where the Git invocation starts. */
  readonly invocationStart?: number;
}

// Commands that run or contact programs, servers, or credential stores that
// Tripwire cannot inspect, with the safe next step for each.
const NEVER_RUN: ReadonlyMap<string, string> = new Map([
  ['difftool', 'Use `git diff`, which prints the change without launching a configured tool.'],
  ['mergetool', 'Resolve conflicts by editing the files, then `git add` them.'],
  ['gui', 'Use `git status` and `git diff` in the terminal.'],
  ['citool', 'Use `git status` and `git commit -m "<message>"`.'],
  ['gitk', 'Use `git log --graph --oneline`.'],
  ['gitweb', 'Use `git log` and `git show`.'],
  ['instaweb', 'Use `git log` and `git show`.'],
  ['web--browse', 'Print the URL instead of opening a browser.'],
  ['daemon', 'Do not serve repositories from an agent session.'],
  ['http-backend', 'Do not serve repositories from an agent session.'],
  ['send-email', 'Draft the patch with `git format-patch` and let Sean send it.'],
  ['imap-send', 'Draft the patch with `git format-patch` and let Sean send it.'],
  ['credential', 'Credentials are off-limits. Use `gh auth status` to check access.'],
  ['credential-cache', 'Credentials are off-limits.'],
  ['credential-store', 'Credentials are off-limits.'],
  ['for-each-repo', 'Run the Git command in each repository with `git -C <dir> <command>`.'],
  ['merge-index', 'Use `git merge` to merge branches.'],
  ['merge-one-file', 'Use `git merge` to merge branches.'],
  ['sh-setup', 'This is an internal helper script.'],
  ['sh-i18n', 'This is an internal helper script.'],
  ['bisect--helper', 'Use `git bisect start|good|bad|reset`.'],
  ['submodule--helper', 'Use `git submodule status`.'],
  ['scalar', 'Use `git clone` and `git fetch` directly.'],
  ['cvsserver', 'Do not serve repositories from an agent session.'],
  ['cvsimport', 'Import in a separate session that Sean runs.'],
  ['cvsexportcommit', 'Export in a separate session that Sean runs.'],
  ['archimport', 'Import in a separate session that Sean runs.'],
  ['p4', 'Run Perforce sync in a separate session that Sean runs.'],
  ['svn', 'Run Subversion sync in a separate session that Sean runs.'],
]);

// Commands that can start an editor or a pager for a message or a todo list.
const EDITOR_COMMANDS: ReadonlySet<string> = new Set([
  'commit',
  'merge',
  'tag',
  'rebase',
  'revert',
  'cherry-pick',
  'notes',
  'config',
  'add',
  'pull',
  'am',
  'branch',
  'history',
]);

const EDITOR_VARIABLES = ['GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'VISUAL', 'EDITOR'] as const;
const EDITOR_CONFIG_KEYS = ['core.editor', 'sequence.editor'] as const;

// Commands that take a remote name, a URL, or a transport option.
const TRANSPORT_COMMANDS: ReadonlySet<string> = new Set([
  'fetch',
  'pull',
  'push',
  'clone',
  'ls-remote',
  'archive',
  'remote',
  'submodule',
  'bundle',
  'fetch-pack',
  'send-pack',
]);

const DIFF_COMMANDS: ReadonlySet<string> = new Set([
  'diff',
  'log',
  'show',
  'diff-tree',
  'diff-index',
  'diff-files',
  'range-diff',
  'whatchanged',
  'format-patch',
  'reflog',
  'shortlog',
]);

const DRIVER_COMMANDS: ReadonlySet<string> = new Set([
  ...DIFF_COMMANDS,
  'blame',
  'annotate',
  'cat-file',
  'grep',
  'stash',
]);

const HELPER_URL = /(?:^|=)[A-Za-z][\w+.-]*::/u;
const SENSITIVE_KEY = /(?:password|passwd|token|secret|credential|extraheader|askpass|auth)/iu;

const VAR_NAMES = new Set([
  'GIT_AUTHOR_IDENT',
  'GIT_COMMITTER_IDENT',
  'GIT_EDITOR',
  'GIT_PAGER',
  'GIT_DEFAULT_BRANCH',
]);

const globalOptionDenial = (input: ExecutionInput): Decision | null => {
  const before = input.words.slice(1, input.subcommandIndex);

  if (before.some((word) => /^--exec-path=./u.test(word.value))) {
    return deny(
      'git-exec-path',
      '`git --exec-path=<dir>` makes Git run its subcommands from another directory. Remove the option.',
    );
  }

  return null;
};

// Keys that a merge or rebase rule already classifies with its own approval
// prompt. Every other command rejects them here.
const HANDLED_KEYS: ReadonlyMap<string, RegExp> = new Map([
  ['merge', /^(?:merge\..+\.driver|pull\.twohead|pull\.octopus)$/u],
  ['rebase', /^rebase\.instructionformat$/u],
]);

const settingDenial = (input: ExecutionInput): Decision | null => {
  const handled = HANDLED_KEYS.get(input.subcommand);

  const configOverrides =
    handled === undefined
      ? input.configOverrides
      : new Map([...input.configOverrides].filter(([key]) => !handled.test(key)));

  const setting = unsafeAnySetting(
    { bindings: input.bindings, configOverrides },
    {
      subcommand: input.subcommand,
      subArgs: input.subArgs,
      invocationStart: input.invocationStart,
    },
  );

  if (setting === null) {
    return null;
  }

  if (setting.startsWith('alias.')) {
    return deny(
      'git-alias-override',
      `\`${setting}\` defines a Git alias on the command line, and an alias can run a shell command or a destructive command that Tripwire does not see. Run the underlying Git command directly.`,
    );
  }

  return deny(
    'git-program-setting',
    `\`${setting}\` can make Git run an uninspected program or write an arbitrary path. Remove it. Ordinary \`-c user.name=...\`, \`-c user.email=...\` and \`-c core.editor=true\` stay allowed.`,
  );
};

const isNeutralEditor = (value: string | null): boolean =>
  value !== null && (value === '' || NEUTRAL_EDITOR_VALUES.has(value));

const editorDenial = (input: ExecutionInput): Decision | null => {
  if (!EDITOR_COMMANDS.has(input.subcommand)) {
    return null;
  }

  const environment = EDITOR_VARIABLES.find((name) => {
    const word = input.bindings.get(name);

    return word !== undefined && !(word.kind === 'literal' && isNeutralEditor(word.value));
  });

  const configKey = EDITOR_CONFIG_KEYS.find(
    (key) =>
      input.configOverrides.has(key) && !isNeutralEditor(input.configOverrides.get(key) ?? null),
  );

  const name = environment ?? configKey;

  return name === undefined
    ? null
    : deny(
        'git-editor-override',
        `\`${name}\` names an editor program that \`git ${input.subcommand}\` can run. Use \`GIT_EDITOR=true\` or \`GIT_SEQUENCE_EDITOR=true\` to suppress the editor, and pass messages with \`-m\`.`,
      );
};

const cloneConfigKeys = (
  args: readonly string[],
): readonly (readonly [string, string | null])[] => {
  const pairs: (readonly [string, string | null])[] = [];

  const add = (assignment: string): void => {
    const equals = assignment.indexOf('=');

    pairs.push([
      (equals === -1 ? assignment : assignment.slice(0, equals)).toLowerCase(),
      equals === -1 ? '' : assignment.slice(equals + 1),
    ]);
  };

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (argument === '-c' || argument === '--config') {
      add(args[index + 1] ?? '');
      index += 1;
    } else if (argument.startsWith('--config=')) {
      add(argument.slice('--config='.length));
    } else if (/^-c./u.test(argument)) {
      add(argument.slice(2));
    }
  }

  return pairs;
};

const templateDenial = (input: ExecutionInput, options: readonly string[]): Decision | null =>
  hasLongOption(options, 'template')
    ? deny(
        'git-template',
        `\`git ${input.subcommand} --template\` copies hook scripts from a directory into the new repository, and the next checkout runs them. Remove \`--template\`.`,
      )
    : null;

const cloneDenial = (input: ExecutionInput, options: readonly string[]): Decision | null => {
  const unsafe = cloneConfigKeys(options).find(([key, value]) => !harmlessEverywhere(key, value));

  if (unsafe !== undefined) {
    return deny(
      'git-clone-config',
      `\`git clone -c ${unsafe[0]}\` writes a setting that can run a program in the new repository. Clone without it.`,
    );
  }

  if (hasShortOption(options, 'u', 'bocj')) {
    return deny(
      'git-transport-program',
      '`git clone -u` names a program that Git runs on the remote side. Remove it.',
    );
  }

  return templateDenial(input, options);
};

// `full=$(git rev-parse <literal revision>)` holds an object name, which `git archive` takes as a
// tree-ish. The output of `git rev-parse <revision>` is never an option, so a reference to it
// cannot be `--remote`, `--exec` or a helper URL.
const REVISION_ASSIGNMENT =
  /^[A-Za-z_]\w*="?\$\(git(?: -C (?:\$\w+|\$\{\w+\}|[\w./-]+))? rev-parse (?:--verify )?[A-Za-z0-9][\w./~^@{}-]*\)"?$/u;

const REFERENCE = /^"?\$(?:\{(?<braced>\w+)\}|(?<bare>\w+))"?$/u;

const isRevisionReference = (
  word: ShellWord,
  bindings: ReadonlyMap<string, ShellWord>,
): boolean => {
  const groups = REFERENCE.exec(word.source)?.groups;
  const binding = bindings.get(groups?.['braced'] ?? groups?.['bare'] ?? '');

  return binding !== undefined && REVISION_ASSIGNMENT.test(binding.source);
};

// Pure static brace expansion pathspec with no leading `-`, no `:`, and no shell expansions.
const STATIC_BRACE_PATHSPEC =
  /^[A-Za-z0-9._/@+~][A-Za-z0-9._/@+~-]*(?:\{[A-Za-z0-9._/@+~,-]+\}[A-Za-z0-9._/@+~-]*)+$/u;

const hasSafeStaticCandidates = (word: ShellWord): boolean =>
  STATIC_BRACE_PATHSPEC.test(word.source) ||
  (word.candidates !== undefined &&
    word.candidates.length > 0 &&
    word.candidates.every(
      (candidate) =>
        candidate.length > 0 && !candidate.startsWith('-') && !HELPER_URL.test(candidate),
    ));

const hasComputedArgument = (input: ExecutionInput): boolean =>
  input.words
    .slice(input.subcommandIndex + 1)
    .some(
      (word) =>
        word.kind === 'dynamic' &&
        !hasSafeStaticCandidates(word) &&
        !(input.subcommand === 'archive' && isRevisionReference(word, input.bindings)),
    );

const transportDenial = (input: ExecutionInput): Decision | null => {
  if (!TRANSPORT_COMMANDS.has(input.subcommand)) {
    return null;
  }

  const args = input.subArgs;
  const options = optionArguments(args);

  if (hasComputedArgument(input)) {
    return deny(
      'git-dynamic-transport-argument',
      `Tripwire cannot see a computed argument to \`git ${input.subcommand}\`; it could be \`--upload-pack=<program>\` or a helper URL. Write the remote and branch as literal words.`,
    );
  }

  if (args.some((argument) => HELPER_URL.test(argument))) {
    return deny(
      'git-transport-helper',
      `\`git ${input.subcommand}\` names a \`<helper>::\` remote such as \`ext::\` or \`fd::\`, which runs a program. Use an \`https://\`, \`ssh://\`, or local path remote.`,
    );
  }

  const programOption = hasLongOption(
    options,
    'upload-pack',
    'receive-pack',
    'exec',
    'upload-archive',
    'refmap',
  );

  const outputOption =
    input.subcommand !== 'archive' &&
    input.subcommand !== 'bundle' &&
    hasLongOption(options, 'output');

  if (programOption || outputOption) {
    return deny(
      'git-transport-program',
      `\`git ${input.subcommand}\` carries a program, refmap, or output-file option (\`--upload-pack\`, \`--receive-pack\`, \`--exec\`, \`--refmap\`, \`--output\`) that makes Git run a program or write a file. Remove it.`,
    );
  }

  return input.subcommand === 'clone' ? cloneDenial(input, options) : null;
};

const driverDenial = (input: ExecutionInput): Decision | null => {
  const options = optionArguments(input.subArgs);

  if (DRIVER_COMMANDS.has(input.subcommand) && hasLongOption(options, 'ext-diff', 'textconv')) {
    return deny(
      'git-diff-driver',
      `\`git ${input.subcommand} --ext-diff / --textconv\` runs the external diff or text conversion program that the repository configures. Use the plain command.`,
    );
  }

  if (input.subcommand === 'cat-file' && hasLongOption(options, 'filters')) {
    return deny(
      'git-diff-driver',
      '`git cat-file --filters` runs the clean and smudge filter programs. Use `git cat-file -p <object>`.',
    );
  }

  if (DIFF_COMMANDS.has(input.subcommand) && hasLongOption(options, 'output')) {
    return deny(
      'git-output-file',
      `\`git ${input.subcommand} --output\` writes the result to a file path. Redirect the command output instead, for example \`git ${input.subcommand} > <file>\`.`,
    );
  }

  if (
    input.subcommand === 'grep' &&
    (hasLongOption(options, 'open-files-in-pager') || hasShortOption(options, 'O', 'efmABC'))
  ) {
    return deny(
      'git-grep-pager',
      '`git grep -O / --open-files-in-pager` runs a program on the matching files. Use `git grep -n` and open the files yourself.',
    );
  }

  return null;
};

const firstOperand = (args: readonly string[]): string | undefined =>
  args.find((argument) => !argument.startsWith('-'));

const subcommandOperationDenial = (input: ExecutionInput): Decision | null => {
  const operand = firstOperand(input.subArgs);

  if (input.subcommand === 'bisect' && ['run', 'visualize', 'view'].includes(operand ?? '')) {
    return deny(
      'git-bisect-run',
      `\`git bisect ${operand}\` runs a command or a viewer for every step. Step manually with \`git bisect good\` and \`git bisect bad\`, and run your test between steps.`,
    );
  }

  if (input.subcommand === 'submodule' && operand === 'foreach') {
    return deny(
      'git-submodule-foreach',
      '`git submodule foreach` runs a shell command in every submodule. Run the command with `git -C <submodule> <command>`.',
    );
  }

  if (
    input.subcommand === 'maintenance' &&
    ['register', 'unregister', 'start', 'stop'].includes(operand ?? '')
  ) {
    return deny(
      'git-maintenance-schedule',
      `\`git maintenance ${operand}\` edits global config and the system scheduler. Use \`git maintenance run\`, or ask Sean.`,
    );
  }

  if (input.subcommand === 'init') {
    return templateDenial(input, optionArguments(input.subArgs));
  }

  return null;
};

const helpDenial = (input: ExecutionInput): Decision | null => {
  const options = optionArguments(input.subArgs);

  const opensViewer =
    hasLongOption(options, 'web', 'info', 'format') ||
    options.some((argument) => argument === '-w' || argument === '-i');

  return input.subcommand === 'help' && opensViewer
    ? deny(
        'git-help-viewer',
        '`git help --web / --info / --format` starts a browser or viewer program. Use `git help <command>` or `git <command> -h`.',
      )
    : null;
};

const varDenial = (input: ExecutionInput): Decision | null => {
  if (input.subcommand !== 'var') {
    return null;
  }

  const operands = optionArguments(input.subArgs);

  return operands.length > 0 && operands.every((argument) => VAR_NAMES.has(argument))
    ? null
    : deny(
        'git-var-list',
        '`git var -l` and other `git var` forms print the whole configuration, including credentials. Name one variable: `git var GIT_AUTHOR_IDENT`, `GIT_COMMITTER_IDENT`, `GIT_EDITOR`, `GIT_PAGER`, or `GIT_DEFAULT_BRANCH`.',
      );
};

const CONFIG_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '--file',
  '-f',
  '--type',
  '--default',
  '--blob',
  '--comment',
]);

const configKeys = (args: readonly string[]): readonly string[] => {
  const keys: string[] = [];

  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index] ?? '';

    if (CONFIG_VALUE_OPTIONS.has(argument)) {
      index += 1;
    } else if (!argument.startsWith('-')) {
      keys.push(argument);
    }
  }

  return keys;
};

// `--get-regexp` prints every matching key with its value. A pattern anchored
// at a literal prefix that names only harmless sections (`^core.`, `^user.name`)
// cannot reach `credential.*`, `url.*.insteadof`, or a token-bearing key.
const SAFE_REGEXP_PREFIXES: readonly string[] = [
  'core',
  'user.name',
  'user.email',
  'fetch',
  'pull',
  'push',
  'branch',
  'remote.origin.fetch',
  'merge',
  'rebase',
  'gc',
  'maintenance',
  'commitgraph',
  'diff',
  'color',
  'advice',
  'init',
  'status',
  'log',
  'rerere',
];

const REGEXP_BODY = /^(?:[\w-]|\\\.|\.|\*)*$/u;
const REGEXP_CREDENTIAL = /(?:credential|token|password|secret|extraheader|askpass|auth|key|url)/iu;

// A branch section holds only tracking and rebase settings. The branch name may hold `/`, `-` and
// digits, and may spell a word such as `auth` or `url` that means nothing here.
const BRANCH_BODY = /^branch(?:[\w\-/@+]|\\\.|\.|\*)*\$?$/iu;

const isSafeKeyPattern = (pattern: string): boolean => {
  if (!pattern.startsWith('^')) {
    return false;
  }

  if (BRANCH_BODY.test(pattern.slice(1))) {
    return true;
  }

  const body = pattern.slice(1).replaceAll(String.raw`\.`, '.');

  return (
    REGEXP_BODY.test(pattern.slice(1)) &&
    !REGEXP_CREDENTIAL.test(body) &&
    SAFE_REGEXP_PREFIXES.some((prefix) => body.toLowerCase().startsWith(prefix))
  );
};

const unsafeKeyListing = (options: readonly string[], keys: readonly string[]): boolean => {
  if (!hasExactOption(options, '--get-regexp')) {
    return false;
  }

  const [pattern] = keys;

  return (
    keys.length !== 1 ||
    pattern === undefined ||
    !isSafeKeyPattern(pattern) ||
    hasExactOption(options, '--list', '--get-urlmatch', '--show-origin', '--file', '--blob')
  );
};

const configDenial = (input: ExecutionInput): Decision | null => {
  if (input.subcommand !== 'config') {
    return null;
  }

  const options = optionArguments(input.subArgs);
  const keys = configKeys(options);

  const listing =
    hasShortOption(options, 'l', 'f') ||
    hasExactOption(options, '--list', '--get-urlmatch') ||
    unsafeKeyListing(options, keys) ||
    (keys.length === 0 && hasExactOption(options, '--show-origin', '--show-scope'));

  if (listing) {
    return deny(
      'git-config-list',
      '`git config --list`, `--get-regexp` and `--show-origin` without a key print every setting, including credentials and remote URLs with tokens. Read one key: `git config --get <section.key>`.',
    );
  }

  if (keys.some((key) => SENSITIVE_KEY.test(key))) {
    return deny(
      'git-config-secret',
      'This `git config` key can hold a credential or token. Read a non-secret key such as `user.name` or `remote.origin.url`.',
    );
  }

  if (
    hasExactOption(
      options,
      '--unset',
      '--unset-all',
      '--add',
      '--replace-all',
      '--rename-section',
      '--remove-section',
    )
  ) {
    return deny(
      'git-config-write',
      'Local git config writes should be done explicitly. To read a value, use `git config --get <key>`.',
    );
  }

  return null;
};

const hookDecision = (input: ExecutionInput): Decision | null =>
  input.subcommand === 'hook'
    ? ask(
        'git-hook-run',
        '`git hook run` executes the repository hook scripts. Confirm which hook runs and that its contents are expected.',
      )
    : null;

const neverRunDenial = (input: ExecutionInput): Decision | null => {
  const advice = NEVER_RUN.get(input.subcommand);

  return advice === undefined
    ? null
    : deny(
        'git-program-execution',
        `\`git ${input.subcommand}\` runs or contacts programs, servers, or credential helpers that Tripwire cannot inspect. ${advice}`,
      );
};

// First denial for an invocation, or null when it passes the gate. Hook
// decisions that ask come last so a denial always wins.
const executionDecision = (input: ExecutionInput): Decision | null =>
  globalOptionDenial(input) ??
  settingDenial(input) ??
  editorDenial(input) ??
  neverRunDenial(input) ??
  transportDenial(input) ??
  driverDenial(input) ??
  subcommandOperationDenial(input) ??
  helpDenial(input) ??
  varDenial(input) ??
  configDenial(input) ??
  hookDecision(input);

export type { ExecutionInput };

export { executionDecision };
