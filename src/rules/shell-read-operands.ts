import type { ShellInvocation, ShellWord } from '../lib/bash';
import { SAFE_HEADS } from './read/heads';

// Which words of a reader command may name a file the command reads. Extractors over-approximate
// on purpose: a word only matters when it spells a protected name, so a stray option value is
// harmless. Metadata commands (`ls`, `stat`, `test`, `file`, `wc`, `fd`, `find`) are not readers.

const pseudoWord = (word: ShellWord, value: string): ShellWord => ({
  ...word,
  value,
  source: value,
  kind: word.kind === 'dynamic' ? 'dynamic' : 'literal',
});

const isOption = (value: string): boolean => value.startsWith('-') && value !== '-';

/** Words after the head that are not options. `--` ends option parsing. */
const positional = (words: readonly ShellWord[]): ShellWord[] => {
  const result: ShellWord[] = [];
  let options = true;

  for (const word of words) {
    if (options && word.value === '--') {
      options = false;
    } else if (!options || !isOption(word.value)) {
      result.push(word);
    }
  }

  return result;
};

/** The value of every `--name=value` option, as its own candidate path. */
const longOptionValues = (words: readonly ShellWord[]): ShellWord[] =>
  words.flatMap((word) => {
    const match = /^--[^=]+=(?<value>.+)$/u.exec(word.value);

    return word.kind !== 'dynamic' && match?.groups?.['value'] !== undefined
      ? [pseudoWord(word, match.groups['value'])]
      : [];
  });

const plainOperands = (command: ShellInvocation): ShellWord[] => {
  const words = command.words.slice(1);

  return [...positional(words), ...longOptionValues(words)];
};

const isRemoteOperand = (value: string): boolean => /^[^/]+:/u.test(value);

const transferOperands = (command: ShellInvocation): ShellWord[] =>
  plainOperands(command).filter((word) => !isRemoteOperand(word.value));

interface ScriptHead {
  /** `-e` supplies a pattern or program, so the next word is not a file. */
  readonly expression: boolean;
  /** `-f` names a file of patterns or program text. */
  readonly file: boolean;
  /** Without `-e` or `-f`, the first operand is the pattern or program. */
  readonly skipFirst: boolean;
  /** BSD `sed -i '' script file`: an empty word after `-i` is the backup suffix, not an operand. */
  readonly detachedSuffix?: boolean;
}

const SCRIPT_HEADS: Readonly<Record<string, ScriptHead>> = {
  grep: { expression: true, file: true, skipFirst: true },
  egrep: { expression: true, file: true, skipFirst: true },
  fgrep: { expression: true, file: true, skipFirst: true },
  zgrep: { expression: true, file: true, skipFirst: true },
  rg: { expression: true, file: true, skipFirst: true },
  ag: { expression: true, file: true, skipFirst: true },
  ack: { expression: true, file: true, skipFirst: true },
  sed: { expression: true, file: true, skipFirst: true, detachedSuffix: true },
  awk: { expression: true, file: true, skipFirst: true },
  gawk: { expression: true, file: true, skipFirst: true },
  mawk: { expression: true, file: true, skipFirst: true },
  jq: { expression: false, file: true, skipFirst: true },
  yq: { expression: false, file: true, skipFirst: true },
  perl: { expression: true, file: false, skipFirst: false },
  ruby: { expression: true, file: false, skipFirst: false },
};

const LONG_EXPRESSION = new Set(['--regexp', '--expression', '--pattern']);
const LONG_FILE = new Set(['--file', '--from-file', '--ignore-file']);

interface ScriptState {
  patternGiven: boolean;
  skipNext: boolean;
  fileNext: boolean;
  readonly operands: ShellWord[];
}

const longScriptOption = (word: ShellWord, state: ScriptState): void => {
  const [name = '', ...rest] = word.value.split('=');
  const hasValue = rest.length > 0;

  if (LONG_EXPRESSION.has(name)) {
    state.patternGiven = true;
    state.skipNext = !hasValue;
  } else if (LONG_FILE.has(name)) {
    state.patternGiven ||= name !== '--ignore-file';

    if (hasValue) {
      state.operands.push(pseudoWord(word, rest.join('=')));
    } else {
      state.fileNext = true;
    }
  } else if (hasValue) {
    state.operands.push(pseudoWord(word, rest.join('=')));
  }
};

const shortScriptCluster = (value: string, config: ScriptHead, state: ScriptState): void => {
  if (config.expression && value.endsWith('e')) {
    state.patternGiven = true;
    state.skipNext = true;
  } else if (config.file && value.endsWith('f')) {
    state.patternGiven = true;
    state.fileNext = true;
  }
};

const IN_PLACE_CLUSTER = /^-[A-Za-z]*i$/u;

// True for the empty word that follows `-i` when a script and a file come after it.
const suffixSkipped = (config: ScriptHead, words: readonly ShellWord[], index: number): boolean => {
  const word = words[index];
  const before = words[index - 1];

  return (
    config.detachedSuffix === true &&
    word?.kind === 'literal' &&
    word.value === '' &&
    IN_PLACE_CLUSTER.test(before?.value ?? '') &&
    words[index + 1] !== undefined &&
    words[index + 2] !== undefined
  );
};

const scriptOperands = (command: ShellInvocation, config: ScriptHead): ShellWord[] => {
  const state: ScriptState = {
    patternGiven: false,
    skipNext: false,
    fileNext: false,
    operands: [],
  };

  const positionals: ShellWord[] = [];
  const words = command.words.slice(1);
  let options = true;

  for (const [index, word] of words.entries()) {
    const { value } = word;

    if (suffixSkipped(config, words, index)) {
      // The empty backup suffix of BSD `sed -i ''` is neither a script nor a file.
    } else if (state.skipNext) {
      state.skipNext = false;
    } else if (state.fileNext) {
      state.fileNext = false;
      state.operands.push(word);
    } else if (options && value === '--') {
      options = false;
    } else if (options && value.startsWith('--')) {
      longScriptOption(word, state);
    } else if (options && isOption(value)) {
      shortScriptCluster(value, config, state);
    } else {
      positionals.push(word);
    }
  }

  const files = config.skipFirst && !state.patternGiven ? positionals.slice(1) : positionals;

  return [...state.operands, ...files];
};

const opensslOperands = (command: ShellInvocation): ShellWord[] => plainOperands(command).slice(1);

const ddOperands = (command: ShellInvocation): ShellWord[] =>
  command.words
    .slice(1)
    .flatMap((word) =>
      word.kind !== 'dynamic' && word.value.startsWith('if=')
        ? [pseudoWord(word, word.value.slice(3))]
        : [],
    );

const takeOptionValue = (
  words: readonly ShellWord[],
  index: number,
  names: readonly string[],
): ShellWord | null => {
  const word = words[index];

  if (word === undefined || word.kind === 'dynamic') {
    return null;
  }

  for (const name of names) {
    if (word.value === name) {
      const next = words[index + 1];

      return next !== undefined && next.kind !== 'dynamic' ? next : null;
    }

    if (name.startsWith('--') && word.value.startsWith(`${name}=`)) {
      return pseudoWord(word, word.value.slice(name.length + 1));
    }

    if (!name.startsWith('--') && word.value.startsWith(name) && word.value.length > name.length) {
      return pseudoWord(word, word.value.slice(name.length));
    }
  }

  return null;
};

const CURL_DATA = ['-d', '--data', '--data-binary', '--data-ascii', '--json', '--data-urlencode'];
const CURL_FORM = ['-F', '--form'];
const CURL_UPLOAD = ['-T', '--upload-file'];

const fileFromData = (value: string): string | null => {
  const match = /^[^=@]*@(?<file>.+)$/u.exec(value);

  return match?.groups?.['file'] ?? null;
};

const fileFromForm = (value: string): string | null => {
  const match = /[=][@<](?<file>[^;]+)/u.exec(value);

  return match?.groups?.['file'] ?? null;
};

const curlOperands = (command: ShellInvocation): ShellWord[] => {
  const words = command.words.slice(1);
  const found: ShellWord[] = [];

  for (let index = 0; index < words.length; index += 1) {
    const data = takeOptionValue(words, index, CURL_DATA);
    const form = takeOptionValue(words, index, CURL_FORM);
    const upload = takeOptionValue(words, index, CURL_UPLOAD);

    for (const [option, extract] of [
      [data, fileFromData],
      [form, fileFromForm],
      [upload, (value: string) => (value === '-' ? null : value)],
    ] as const) {
      const file = option === null ? null : extract(option.value);

      if (option !== null && file !== null) {
        found.push(pseudoWord(option, file));
      }
    }
  }

  return found;
};

const WGET_FILES = ['--post-file', '--body-file', '--input-file', '-i'];

const wgetOperands = (command: ShellInvocation): ShellWord[] => {
  const words = command.words.slice(1);

  return words.flatMap((_word, index) => {
    const value = takeOptionValue(words, index, WGET_FILES);

    return value === null ? [] : [value];
  });
};

const GIT_READ_COMMANDS = new Set([
  'show',
  'diff',
  'cat-file',
  'blame',
  'annotate',
  'log',
  'grep',
  'diff-tree',
  'diff-index',
  'whatchanged',
]);

const GIT_VALUE_OPTIONS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace']);

const GIT_PATCH_FLAGS = new Set(['-p', '-u', '--patch', '--cc', '-c', '--patch-with-stat']);

const GIT_NAME_FLAGS = new Set([
  '--name-only',
  '--name-status',
  '--stat',
  '--numstat',
  '--shortstat',
  '--summary',
  '--quiet',
  '-q',
]);

// A log, diff, or show that prints names or counts but no patch text leaks no content.
const gitShowsNamesOnly = (subcommand: string, flags: readonly string[]): boolean => {
  if (flags.some((flag) => GIT_PATCH_FLAGS.has(flag))) {
    return false;
  }

  return subcommand === 'log' || flags.some((flag) => GIT_NAME_FLAGS.has(flag));
};

const gitOperands = (command: ShellInvocation): ShellWord[] => {
  const words = command.words.slice(1);
  let index = 0;

  while (index < words.length) {
    const value = words[index]?.value ?? '';

    if (GIT_VALUE_OPTIONS.has(value)) {
      index += 2;
    } else if (value.startsWith('-')) {
      index += 1;
    } else {
      break;
    }
  }

  const subcommand = words[index]?.value ?? '';

  if (!GIT_READ_COMMANDS.has(subcommand) || gitShowsNamesOnly(subcommand, command.flags)) {
    return [];
  }

  const rest = words.slice(index + 1);
  const separator = rest.findIndex((word) => word.value === '--');
  const pathspecs = separator === -1 ? [] : rest.slice(separator + 1);

  // `git grep PATTERN` makes the first operand a pattern, so only `rev:path` and pathspecs count.
  const beforeSeparator = separator === -1 ? rest : rest.slice(0, separator);
  const loose = subcommand === 'grep' ? [] : beforeSeparator;

  const candidates = [...loose.filter((word) => !isOption(word.value)), ...pathspecs];

  const withRevisions =
    subcommand === 'grep'
      ? rest.filter((word) => !isOption(word.value) && word.value.includes(':'))
      : [];

  return [...candidates, ...withRevisions].flatMap((word) => {
    if (word.kind === 'dynamic') {
      return [];
    }

    const colon = word.value.lastIndexOf(':');

    return [colon === -1 ? word : pseudoWord(word, word.value.slice(colon + 1))];
  });
};

const PLAIN_READERS = new Set([
  'cat',
  'tac',
  'head',
  'tail',
  'less',
  'more',
  'most',
  'bat',
  'batcat',
  'nl',
  'od',
  'xxd',
  'hexdump',
  'hd',
  'strings',
  'base64',
  'cut',
  'sort',
  'uniq',
  'tr',
  'paste',
  'join',
  'comm',
  'diff',
  'cmp',
  'sdiff',
  'rev',
  'fold',
  'fmt',
  'column',
  'expand',
  'unexpand',
  'pr',
  'split',
  'csplit',
  'gzip',
  'gunzip',
  'zcat',
  'bzip2',
  'xz',
  'zstd',
  'source',
  '.',
  'dasel',
  'fx',
]);

const TRANSFER_READERS = new Set([
  'cp',
  'mv',
  'rsync',
  'scp',
  'install',
  'ditto',
  'zip',
  '7z',
  '7za',
  '7zz',
]);

// Options whose value is a credential or config file for the tool itself, not an operand to read.
const CONSUMING_OPTION =
  /^--[A-Za-z-]*(?:env|config|cert|key|identity|credential|token|secret|auth|ssh|profile)/iu;

// An unlisted command that names a protected file as an operand may read it: `iconv`, `shuf`,
// `sqlite3`, `plutil`, `delta`, `xzcat`, `sh`, `python3`, `node`, `open`. The value of an option
// that names a config, key, or env file for the tool itself (`--env-file .env`) is not an operand.
const genericOperands = (command: ShellInvocation): ShellWord[] => {
  if (SAFE_HEADS.has(command.head)) {
    return [];
  }

  const operands: ShellWord[] = [];
  let options = true;
  let afterOption = false;

  for (const word of command.words.slice(1)) {
    const { value } = word;

    if (options && value === '--') {
      options = false;
      afterOption = false;
    } else if (options && isOption(value)) {
      afterOption = value.startsWith('--') && CONSUMING_OPTION.test(value);

      if (value.includes('=') && !CONSUMING_OPTION.test(value)) {
        operands.push(...longOptionValues([word]));
      }
    } else {
      if (!afterOption) {
        operands.push(word);
      }

      afterOption = false;
    }
  }

  return operands;
};

/** Candidate file operands that `command` would read. An empty list means it reads none. */
const readOperands = (command: ShellInvocation): ShellWord[] => {
  const { head } = command;

  if (PLAIN_READERS.has(head)) {
    return plainOperands(command);
  }

  if (TRANSFER_READERS.has(head)) {
    return transferOperands(command);
  }

  const script = SCRIPT_HEADS[head];

  if (script !== undefined) {
    // `rg --files` lists names only.
    return head === 'rg' && command.flags.includes('--files')
      ? []
      : scriptOperands(command, script);
  }

  switch (head) {
    case 'openssl': {
      return opensslOperands(command);
    }

    case 'dd': {
      return ddOperands(command);
    }

    case 'tar': {
      // Create mode reads its sources; list and extract modes read the archive, and `-xO` prints it.
      return plainOperands(command);
    }

    case 'curl': {
      return curlOperands(command);
    }

    case 'wget': {
      return wgetOperands(command);
    }

    case 'git': {
      return gitOperands(command);
    }

    default: {
      return genericOperands(command);
    }
  }
};

/** File operands of `sed`, `awk`, `perl`, `grep`, and similar: everything but the program text. */
const scriptFileOperands = (command: ShellInvocation): ShellWord[] => {
  const script = SCRIPT_HEADS[command.head];

  return script === undefined ? [] : scriptOperands(command, script);
};

export { readOperands, scriptFileOperands };
