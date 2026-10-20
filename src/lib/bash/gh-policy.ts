import { ghExtraRefusal } from './gh-extras';
import type { ShellInvocation } from './types';

interface GhVerdict {
  readonly rule: string;
  readonly action: 'deny' | 'ask';
  readonly message: string;
}

// Built from `gh --help` (CORE, GITHUB ACTIONS and ADDITIONAL sections) plus `help`.
// test/gh-policy.test.ts compares this list with a saved copy of that output.
const GH_CORE_COMMANDS: ReadonlySet<string> = new Set([
  'agent-task',
  'alias',
  'api',
  'attestation',
  'auth',
  'browse',
  'cache',
  'codespace',
  'completion',
  'config',
  'copilot',
  'discussion',
  'extension',
  'gist',
  'gpg-key',
  'help',
  'issue',
  'label',
  'licenses',
  'org',
  'pr',
  'preview',
  'project',
  'release',
  'repo',
  'ruleset',
  'run',
  'search',
  'secret',
  'skill',
  'ssh-key',
  'status',
  'variable',
  'workflow',
]);

const GROUP_ALIASES: ReadonlyMap<string, string> = new Map([
  ['ext', 'extension'],
  ['extensions', 'extension'],
  ['skills', 'skill'],
  ['codespaces', 'codespace'],
]);

const names = (...list: readonly string[]): ReadonlySet<string> => new Set([...list, 'ls']);

// Subcommands that only read shared GitHub state (or write only local files).
const READ_ONLY: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['pr', names('view', 'list', 'status', 'checks', 'diff', 'update-branch')],
  ['issue', names('view', 'list', 'status')],
  ['repo', names('view', 'list', 'clone', 'gitignore', 'license')],
  ['release', names('view', 'list', 'download')],
  ['workflow', names('view', 'list')],
  ['run', names('view', 'list', 'watch', 'download')],
  ['cache', names('list')],
  ['label', names('list')],
  ['gist', names('view', 'list', 'clone')],
  ['secret', names('list')],
  ['variable', names('list', 'get')],
  ['ssh-key', names('list')],
  ['gpg-key', names('list')],
  ['auth', new Set(['status'])],
  ['codespace', names('list', 'view', 'logs')],
  ['project', names('view', 'list', 'field-list', 'item-list')],
  ['ruleset', names('view', 'list', 'check')],
  ['org', names('list')],
  ['discussion', names('view', 'list')],
  ['agent-task', names('list', 'view')],
  ['skill', new Set(['list', 'search', 'preview'])],
  ['config', new Set(['get', 'list'])],
  ['extension', new Set(['list', 'search'])],
  ['alias', new Set(['list'])],
]);

// Commands with no write surface of their own.
const ALWAYS_READ: ReadonlySet<string> = new Set([
  'search',
  'status',
  'completion',
  'licenses',
  'help',
  'attestation',
]);

// Nested groups where only list and view are read-only.
const NESTED_READ: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['repo', new Set(['deploy-key', 'autolink'])],
]);

const verdict = (rule: string, action: 'deny' | 'ask', message: string): GhVerdict => ({
  rule,
  action,
  message,
});

// Workflow runs are routine agent work: confirm each one instead of refusing it. `delete` stays
// denied.
const CONFIRMED_SUBCOMMANDS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['run', new Set(['rerun', 'cancel'])],
  ['workflow', new Set(['run', 'enable', 'disable'])],
]);

const WRITE_ADVICE: ReadonlyMap<string, string> = new Map([
  [
    'pr',
    'Pull request writes (merge, close, edit, comment, review, create, ready, reopen) normally go through `prdr`; this one needs confirmation. `gh pr update-branch` needs none. `gh pr merge <number> --match-head-commit <40-hex sha>` needs none: the merge fails when the head moved. Read with `gh pr view|list|status|checks|diff`.',
  ],
  [
    'auth',
    '`gh auth` can print or change credentials. Only `gh auth status` is allowed. Ask Sean to run login, logout, refresh, setup-git or token himself.',
  ],
  [
    'config',
    '`gh config set` can set an editor or pager that runs commands. Only `gh config get|list` is allowed.',
  ],
  ['copilot', '`gh copilot` runs another agent with your credentials. Ask Sean to run it himself.'],
  ['preview', '`gh preview` runs unreleased gh features. Ask Sean to run it himself.'],
  [
    'codespace',
    '`gh codespace` create, delete, stop, ssh, cp and code change or run code on shared state. Use `gh codespace list|view|logs` to read.',
  ],
]);

const confirmMessage = (group: string, sub: string): string =>
  `\`gh ${group} ${sub}\` starts, stops or switches GitHub Actions work on shared state. It needs confirmation. Read with \`gh ${group} view|list\`${group === 'run' ? ' or `gh run watch`' : ''}.`;

const writeMessage = (group: string, sub: string): string =>
  WRITE_ADVICE.get(group) ??
  `\`gh ${group} ${sub}\` can change shared GitHub state. Agents may read with \`gh ${group} view|list\`; ask Sean to run the write himself.`;

const ALIAS_MESSAGE =
  '`gh alias set|import|delete` is blocked. An alias expands to arbitrary gh commands (`gh api` mutations) or, with `--shell` or a leading `!`, to shell commands, and Tripwire cannot see inside an alias that was defined earlier. Agents must not use `gh alias`: write the full `gh` command instead. `gh alias list` is allowed.';

const EXTENSION_MESSAGE =
  '`gh extension install|upgrade|remove|create|exec|browse` is blocked. Extensions run arbitrary code with your GitHub credentials, and `gh extension exec api ...` would bypass the `gh api` checks. Only `gh extension list|search` is allowed.';

const unknownMessage = (name: string): string =>
  `\`gh ${name}\` is not a core gh command, so it is an extension or an alias. Both run code Tripwire cannot inspect. Use a core gh command (see \`gh --help\`) or \`gh api\` with a literal GET.`;

const hasFlag = (seg: ShellInvocation, ...flags: readonly string[]): boolean => {
  const wanted = new Set(flags);

  return seg.tokens.some((token) => wanted.has(token));
};

const helpOnly = (seg: ShellInvocation): boolean =>
  hasFlag(seg, '--help') && seg.tokens.slice(1).every((t) => !t.startsWith('-') || t === '--help');

// `-w` means `--workflow` for `gh run list`; everywhere else it opens a browser.
const opensBrowser = (seg: ShellInvocation, group: string, sub: string | undefined): boolean =>
  hasFlag(seg, '--web') || (hasFlag(seg, '-w') && !(group === 'run' && sub === 'list'));

const nestedVerdict = (group: string, sub: string, seg: ShellInvocation): GhVerdict | null => {
  const action = seg.tokens.at(3);

  return action === undefined || ['list', 'view', 'ls'].includes(action)
    ? null
    : verdict('gh-write', 'deny', writeMessage(group, `${sub} ${action}`));
};

const SHA_40 = /^[0-9a-f]{40}$/u;
const PR_NUMBER = /^\d+$/u;
const REPO_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9][A-Za-z0-9_.-]*$/u;

// Options of `gh pr merge` that take a value.
const MERGE_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-b',
  '--body',
  '-t',
  '--subject',
  '-F',
  '--body-file',
  '--author-email',
  '-R',
  '--repo',
  '--match-head-commit',
]);

interface MergeArguments {
  readonly flags: ReadonlyMap<string, string>;
  readonly operands: readonly string[];
  readonly admin: boolean;
}

const mergeArguments = (args: readonly string[]): MergeArguments => {
  const flags = new Map<string, string>();
  const operands: string[] = [];
  let admin = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? '';
    const equals = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const flag = equals === -1 ? arg : arg.slice(0, equals);

    if (flag === '--admin') {
      admin = true;
    } else if (MERGE_VALUE_FLAGS.has(flag)) {
      flags.set(flag, equals === -1 ? (args[(index += 1)] ?? '') : arg.slice(equals + 1));
    } else if (!arg.startsWith('-')) {
      operands.push(arg);
    }
  }

  return { flags, operands, admin };
};

// `gh pr merge` that names its pull request and the head commit it expects. GitHub refuses the
// merge when the head moved, so the merge cannot take in a commit the agent never saw. A literal
// number (and a literal `-R` repository) keeps the target fixed. `--admin` skips the branch
// rules, so it still needs confirmation.
const mergeIsPinned = (seg: ShellInvocation): boolean => {
  if (seg.words.some((word) => word.kind !== 'literal')) {
    return false;
  }

  const { flags, operands, admin } = mergeArguments(seg.tokens.slice(3));
  const repo = flags.get('-R') ?? flags.get('--repo');

  return (
    !admin &&
    SHA_40.test(flags.get('--match-head-commit') ?? '') &&
    (repo === undefined || REPO_NAME.test(repo)) &&
    operands.length === 1 &&
    PR_NUMBER.test(operands[0] ?? '')
  );
};

// A subcommand that is not read-only. Pull request writes and workflow runs are routine agent
// work: confirm each one instead of refusing it. A pinned merge needs no confirmation.
const writeVerdict = (seg: ShellInvocation, group: string, sub: string): GhVerdict | null => {
  if (group === 'pr' && sub === 'merge' && mergeIsPinned(seg)) {
    return null;
  }

  if (CONFIRMED_SUBCOMMANDS.get(group)?.has(sub) === true) {
    return verdict('gh-write', 'ask', confirmMessage(group, sub));
  }

  return group === 'pr'
    ? verdict('gh-write', 'ask', writeMessage(group, sub))
    : verdict('gh-write', 'deny', writeMessage(group, sub));
};

const groupVerdict = (seg: ShellInvocation, group: string, sub: string): GhVerdict | null => {
  if (group === 'alias' && sub !== 'list') {
    return verdict('gh-alias', 'deny', ALIAS_MESSAGE);
  }

  if (group === 'extension' && !['list', 'search'].includes(sub)) {
    return verdict('gh-extension', 'deny', EXTENSION_MESSAGE);
  }

  if (NESTED_READ.get(group)?.has(sub) === true) {
    return nestedVerdict(group, sub, seg);
  }

  if (group === 'pr' && sub === 'checkout') {
    return verdict(
      'gh-local-write',
      'ask',
      '`gh pr checkout` changes the local working tree. Confirm, or use `git fetch` into a worktree.',
    );
  }

  if (READ_ONLY.get(group)?.has(sub) === true) {
    return null;
  }

  return writeVerdict(seg, group, sub);
};

const browseVerdict = (seg: ShellInvocation): GhVerdict | null =>
  hasFlag(seg, '-n', '--no-browser')
    ? null
    : verdict(
        'gh-browser',
        'deny',
        '`gh browse` opens a GUI browser. Add `--no-browser` to print the URL instead.',
      );

const classifyGroup = (seg: ShellInvocation, group: string): GhVerdict | null => {
  const sub = seg.tokens.at(2);

  if (helpOnly(seg) || (ALWAYS_READ.has(group) && !opensBrowser(seg, group, sub))) {
    return null;
  }

  if (group === 'browse') {
    return browseVerdict(seg);
  }

  if (opensBrowser(seg, group, sub)) {
    return verdict(
      'gh-browser',
      'deny',
      '`--web` opens a GUI browser. Remove it and read the output in the terminal, or use `--json`.',
    );
  }

  if (sub === undefined || sub.startsWith('-')) {
    return group === 'copilot' || group === 'preview'
      ? verdict('gh-write', 'deny', writeMessage(group, ''))
      : null;
  }

  return groupVerdict(seg, group, sub);
};

const classifyGh = (seg: ShellInvocation): GhVerdict | null => {
  const [, first] = seg.words;

  if (seg.head !== 'gh' || first === undefined) {
    return null;
  }

  const name = seg.tokens[1] ?? '';

  if (first.kind !== 'literal') {
    return verdict('gh-unknown-command', 'deny', unknownMessage('<computed>'));
  }

  if (name.startsWith('-')) {
    return ['--version', '--help'].includes(name)
      ? null
      : verdict('gh-unknown-command', 'deny', unknownMessage(name));
  }

  const group = GROUP_ALIASES.get(name) ?? name;
  const refusal = ghExtraRefusal(seg, group);

  if (refusal !== null) {
    return verdict(refusal.rule, 'deny', refusal.message);
  }

  if (group === 'api') {
    return null;
  }

  return GH_CORE_COMMANDS.has(group)
    ? classifyGroup(seg, group)
    : verdict('gh-unknown-command', 'deny', unknownMessage(name));
};

export { classifyGh, GH_CORE_COMMANDS, type GhVerdict };
