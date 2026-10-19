import type { ShellInvocation, ShellWord } from '../types';

// Programs that start another command, or a shell command string, on behalf of
// the caller. Each handler locates the inner command so the normal policy rules
// judge it: `{ kind: 'command' }` carries argv words, `{ kind: 'shell' }` a
// shell command string, `{ kind: 'sources' }` several shell strings, and
// `{ kind: 'unresolved' }` a form that cannot be read statically.

type LauncherAction =
  | { readonly kind: 'unresolved'; readonly message: string }
  | { readonly kind: 'command'; readonly words: readonly ShellWord[] }
  | { readonly kind: 'shell'; readonly word: ShellWord }
  | { readonly kind: 'sources'; readonly words: readonly ShellWord[] }
  | { readonly kind: 'none' };

type Handler = (invocation: ShellInvocation) => LauncherAction;

const NONE: LauncherAction = { kind: 'none' };

const unresolved = (message: string): LauncherAction => ({ kind: 'unresolved', message });

const literal = (word: ShellWord | undefined): word is ShellWord => word?.kind === 'literal';

const withValue = (word: ShellWord, value: string): ShellWord => ({
  ...word,
  source: value,
  value,
});

const joined = (words: readonly ShellWord[]): ShellWord | null => {
  const [first] = words;
  const last = words.at(-1);

  if (first === undefined || last === undefined) {
    return null;
  }

  const text = words.map((word) => word.value).join(' ');

  return {
    source: text,
    value: text,
    kind: 'literal',
    range: { start: first.range.start, end: last.range.end },
    quoted: true,
  };
};

const ASSIGNMENT = /^[^=\s-][^=\s]*=/u;

// ── cmake -E env|chdir|time ──────────────────────────────────────────────
const cmakeAction: Handler = (invocation) => {
  const { words } = invocation;

  if (words[1]?.value !== '-E') {
    return NONE;
  }

  const sub = words[2]?.value;

  if (sub === 'chdir') {
    return { kind: 'command', words: words.slice(4) };
  }

  if (sub === 'time') {
    return { kind: 'command', words: words.slice(3) };
  }

  if (sub !== 'env') {
    return NONE;
  }

  let index = 3;

  while (index < words.length) {
    const value = words[index]?.value ?? '';

    if (ASSIGNMENT.test(value) || value.startsWith('--unset=') || value === '--') {
      index += 1;
    } else {
      break;
    }
  }

  return { kind: 'command', words: words.slice(index) };
};

// ── sops exec-env and exec-file ──────────────────────────────────────────
const SOPS_VALUE_OPTIONS: ReadonlySet<string> = new Set(['--user', '--filename', '--input-type']);

const sopsAction: Handler = (invocation) => {
  const { words } = invocation;
  const at = words.findIndex((word) => word.value === 'exec-env' || word.value === 'exec-file');

  if (at === -1) {
    return NONE;
  }

  const operands: ShellWord[] = [];

  for (let index = at + 1; index < words.length; index += 1) {
    const word = words[index];

    if (word === undefined) {
      break;
    }

    if (SOPS_VALUE_OPTIONS.has(word.value)) {
      index += 1;
    } else if (!word.value.startsWith('-')) {
      operands.push(word);
    }
  }

  const [, command] = operands;

  return literal(command)
    ? { kind: 'shell', word: command }
    : unresolved('sops exec-env needs a literal command string after the file name.');
};

// ── bwrap, nsjail, firejail ──────────────────────────────────────────────
const afterDashes = (name: string): Handler => {
  return (invocation) => {
    const at = invocation.words.findIndex((word) => word.value === '--');

    return at === -1
      ? unresolved(
          `${name} options take a variable number of words, so put \`--\` before the command.`,
        )
      : { kind: 'command', words: invocation.words.slice(at + 1) };
  };
};

const firejailAction: Handler = (invocation) => {
  const { words } = invocation;
  const dashes = words.findIndex((word) => word.value === '--');

  if (dashes !== -1) {
    return { kind: 'command', words: words.slice(dashes + 1) };
  }

  const start = words.findIndex((word, index) => index > 0 && !word.value.startsWith('-'));

  return start === -1 ? NONE : { kind: 'command', words: words.slice(start) };
};

// ── screen ───────────────────────────────────────────────────────────────
const SCREEN_VALUE_FLAGS = 'StcpsTheP';

const SCREEN_X_SAFE: ReadonlySet<string> = new Set([
  'quit',
  'kill',
  'detach',
  'hardstatus',
  'windowlist',
  'title',
  'sessionname',
  'select',
  'license',
  'info',
  'dumptermcap',
  'redisplay',
  'wall',
  'echo',
  'number',
]);

const screenCommand = (words: readonly ShellWord[]): LauncherAction => {
  const at = words.findIndex((word) => /^-[a-zA-Z]*X$/u.test(word.value));
  const after = words.slice(at + 1);
  const verbAt = after.findIndex((word) => !word.value.startsWith('-'));
  const verb = after[verbAt];
  const rest = verbAt === -1 ? [] : after.slice(verbAt + 1);

  if (verb === undefined) {
    return NONE;
  }

  if (verb.value === 'stuff') {
    const text = rest
      .map((word) => word.value)
      .join(' ')
      .replaceAll(/(?:\\n|\\r|\\015)$/gu, '');

    return rest[0] === undefined ? NONE : { kind: 'shell', word: withValue(rest[0], text) };
  }

  if (verb.value === 'exec' || verb.value === 'screen') {
    return { kind: 'command', words: rest };
  }

  return SCREEN_X_SAFE.has(verb.value)
    ? NONE
    : unresolved(
        `screen -X ${verb.value} can run commands or read command files that Tripwire cannot inspect.`,
      );
};

const screenAction: Handler = (invocation) => {
  const { words } = invocation;

  if (words.some((word) => /^-[a-zA-Z]*X$/u.test(word.value))) {
    return screenCommand(words);
  }

  for (let index = 1; index < words.length; index += 1) {
    const value = words[index]?.value ?? '';

    if (value === '--') {
      return { kind: 'command', words: words.slice(index + 1) };
    }

    if (value.startsWith('-')) {
      const last = value.at(-1) ?? '';
      index += SCREEN_VALUE_FLAGS.includes(last) && !value.startsWith('--') ? 1 : 0;
    } else {
      return { kind: 'command', words: words.slice(index) };
    }
  }

  return NONE;
};

// ── tmux ─────────────────────────────────────────────────────────────────
const TMUX_VALUE_FLAGS: ReadonlySet<string> = new Set(['-c', '-f', '-L', '-S', '-T']);

const TMUX_SHELL_ONE: ReadonlySet<string> = new Set([
  'run-shell',
  'run',
  'if-shell',
  'if',
  'pipe-pane',
  'pipep',
  'confirm-before',
  'confirm',
  'command-prompt',
]);

const TMUX_SHELL_JOINED: ReadonlySet<string> = new Set([
  'new-session',
  'new',
  'new-window',
  'neww',
  'split-window',
  'splitw',
  'respawn-pane',
  'respawnp',
  'respawn-window',
  'respawnw',
  'display-popup',
  'popup',
  'send-keys',
  'send',
]);

const TMUX_SAFE: ReadonlySet<string> = new Set([
  'list-sessions',
  'ls',
  'list-windows',
  'lsw',
  'list-panes',
  'lsp',
  'list-clients',
  'lsc',
  'list-commands',
  'lscm',
  'list-keys',
  'lsk',
  'list-buffers',
  'lsb',
  'has-session',
  'has',
  'display-message',
  'display',
  'show-options',
  'show',
  'show-environment',
  'showenv',
  'capture-pane',
  'capturep',
  'attach-session',
  'attach',
  'a',
  'detach-client',
  'detach',
  'kill-session',
  'kill-server',
  'kill-window',
  'kill-pane',
  'select-window',
  'selectw',
  'select-pane',
  'selectp',
  'rename-session',
  'rename-window',
  'resize-pane',
  'switch-client',
  'switchc',
  'show-messages',
  'showmsgs',
  'wait-for',
  'wait',
  'copy-mode',
  'start-server',
  'start',
  'server-info',
  'info',
]);

const TMUX_OPERAND_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-c',
  '-e',
  '-F',
  '-n',
  '-s',
  '-t',
  '-x',
  '-y',
  '-l',
  '-p',
  '-T',
  '-N',
  '-R',
  '-H',
]);

// Text inside \`#(...)\` in a tmux format string runs as a shell command.
const formatCommands = (words: readonly ShellWord[]): readonly ShellWord[] =>
  words.flatMap((word) => {
    const found: ShellWord[] = [];

    for (const match of word.value.matchAll(/#\((?<inner>[^)]*)\)/gu)) {
      found.push(withValue(word, match.groups?.['inner'] ?? ''));
    }

    return found;
  });

const tmuxOperands = (words: readonly ShellWord[]): readonly ShellWord[] => {
  const operands: ShellWord[] = [];

  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];

    if (word === undefined) {
      break;
    }

    if (TMUX_OPERAND_VALUE_FLAGS.has(word.value)) {
      index += 1;
    } else if (!word.value.startsWith('-')) {
      operands.push(word);
    }
  }

  return operands;
};

interface TmuxGlobals {
  readonly index: number;
  readonly sources: readonly ShellWord[];
  readonly refusal: LauncherAction | null;
}

// Reads tmux's own options: `-c` is a shell command, `-f` a configuration file.
const tmuxGlobals = (words: readonly ShellWord[]): TmuxGlobals => {
  const sources: ShellWord[] = [];
  let index = 1;

  for (; index < words.length; index += 1) {
    const value = words[index]?.value ?? '';

    if (!value.startsWith('-')) {
      break;
    }

    if (TMUX_VALUE_FLAGS.has(value)) {
      const next = words[index + 1];

      if (value === '-f' && next?.value !== '/dev/null') {
        return {
          index,
          sources,
          refusal: unresolved('tmux -f loads a configuration file that can run commands.'),
        };
      }

      if (value === '-c' && literal(next)) {
        sources.push(next);
      }

      index += 1;
    }
  }

  return { index, sources, refusal: null };
};

const tmuxAction: Handler = (invocation) => {
  const { words } = invocation;
  const { index, sources, refusal } = tmuxGlobals(words);

  if (refusal !== null) {
    return refusal;
  }

  const sub = words[index];

  if (sub === undefined) {
    return sources.length === 0 ? NONE : { kind: 'sources', words: sources };
  }

  const rest = words.slice(index + 1);
  const operands = tmuxOperands(rest);
  const known = TMUX_SHELL_ONE.has(sub.value) || TMUX_SHELL_JOINED.has(sub.value);

  if (!known && !TMUX_SAFE.has(sub.value)) {
    return unresolved(
      `tmux ${sub.value} can bind keys, set hooks or load files that run commands, and Tripwire cannot inspect them. Use list, attach, send-keys, run-shell or new-session with a literal command.`,
    );
  }

  const commands: ShellWord[] = [...sources, ...formatCommands(rest)];

  if (TMUX_SHELL_ONE.has(sub.value)) {
    commands.push(...operands);
  } else if (TMUX_SHELL_JOINED.has(sub.value)) {
    const text = joined(operands);

    if (text !== null) {
      commands.push(text);
    }
  }

  return commands.some((word) => !literal(word))
    ? unresolved('tmux received a command that is computed at runtime.')
    : { kind: 'sources', words: commands };
};

// ── at and batch ─────────────────────────────────────────────────────────
const atAction: Handler = (invocation) => {
  const listOnly = invocation.words.some((word) => /^-[a-zA-Z]*[ldrcV]$/u.test(word.value));
  const fromFile = invocation.words.some((word) => /^-[a-zA-Z]*f$/u.test(word.value));

  if (listOnly || fromFile) {
    return NONE;
  }

  const sources: ShellWord[] = [];

  for (const redirect of invocation.redirects) {
    if (redirect.heredoc !== undefined) {
      sources.push({
        source: redirect.heredoc.content,
        value: redirect.heredoc.content,
        kind: 'literal',
        range: redirect.range,
        quoted: redirect.heredoc.quoted,
      });
    } else if (redirect.op === '<<<') {
      sources.push(redirect.target);
    }
  }

  return sources.length === 0
    ? unresolved(
        `${invocation.head} runs a command read from standard input later, and Tripwire cannot inspect piped text. Pass the command as a literal here-string, or write a script file and use \`${invocation.head} -f <file>\`.`,
      )
    : { kind: 'sources', words: sources };
};

// ── launchctl submit ─────────────────────────────────────────────────────
const launchctlAction: Handler = (invocation) => {
  const { words } = invocation;

  if (words[1]?.value !== 'submit') {
    return NONE;
  }

  const dashes = words.findIndex((word) => word.value === '--');
  const programAt = words.findIndex((word) => word.value === '-p');
  const program = programAt === -1 ? undefined : words[programAt + 1];
  const args = dashes === -1 ? [] : words.slice(dashes + 1);

  if (program !== undefined) {
    return { kind: 'command', words: [program, ...args] };
  }

  return args.length === 0
    ? unresolved(
        'launchctl submit needs `-p <program>` or `-- <program> <args>` so Tripwire can read the command.',
      )
    : { kind: 'command', words: args };
};

// ── lldb ─────────────────────────────────────────────────────────────────
const LLDB_COMMAND_OPTIONS: ReadonlySet<string> = new Set([
  '-o',
  '--one-line',
  '-O',
  '--one-line-before-file',
  '-k',
  '--one-line-on-crash',
  '-K',
  '--source-on-crash',
]);

const LLDB_SOURCE_OPTIONS: ReadonlySet<string> = new Set([
  '-s',
  '--source',
  '-S',
  '--source-before-file',
]);

const LLDB_RISK =
  /\b(?:platform\s+shell|shell|script|python|expression|expr|command\s+(?:script|source|alias)|process\s+launch|run)\b|!/u;

const lldbAction: Handler = (invocation) => {
  const { words } = invocation;

  for (let index = 1; index < words.length; index += 1) {
    const value = words[index]?.value ?? '';
    const next = words[index + 1];

    if (LLDB_SOURCE_OPTIONS.has(value)) {
      return unresolved('lldb -s loads a command file that can run shell commands.');
    }

    if (LLDB_COMMAND_OPTIONS.has(value)) {
      if (next === undefined || !literal(next)) {
        return unresolved('lldb -o has a command computed at runtime.');
      }

      if (LLDB_RISK.test(next.value) && !/^(?:run|r)$/u.test(next.value.trim())) {
        return unresolved(
          'lldb -o can run shell commands (`platform shell`) or scripts. Run the program directly in the shell.',
        );
      }

      index += 1;
    }
  }

  const dashes = words.findIndex((word) => word.value === '--');

  return dashes === -1 ? NONE : { kind: 'command', words: words.slice(dashes + 1) };
};

const HANDLERS: ReadonlyMap<string, Handler> = new Map<string, Handler>([
  ['cmake', cmakeAction],
  ['sops', sopsAction],
  ['bwrap', afterDashes('bwrap')],
  ['nsjail', afterDashes('nsjail')],
  ['firejail', firejailAction],
  ['screen', screenAction],
  ['tmux', tmuxAction],
  ['at', atAction],
  ['batch', atAction],
  ['launchctl', launchctlAction],
  ['lldb', lldbAction],
]);

/** The inner command of a launcher, or null when the head is not one of them. */
const inspectLauncher = (invocation: ShellInvocation): LauncherAction | null => {
  const handler = HANDLERS.get(invocation.head);

  return handler === undefined ? null : handler(invocation);
};

export type { LauncherAction };

export { inspectLauncher };
