import type { ShellInvocation } from '../bash';

// A search or listing command is read-only only when every flag is on a short list of flags that
// print results. Anything else (an abbreviation of a dangerous flag, a computed word that could
// expand into one, or a flag that runs another program or writes a file) makes it a writer.

const RG_LONG = new Set([
  'after-context',
  'before-context',
  'binary',
  'byte-offset',
  'case-sensitive',
  'color',
  'colors',
  'column',
  'context',
  'context-separator',
  'count',
  'count-matches',
  'crlf',
  'debug',
  'encoding',
  'engine',
  'file',
  'files',
  'files-with-matches',
  'files-without-match',
  'fixed-strings',
  'follow',
  'glob',
  'glob-case-insensitive',
  'heading',
  'help',
  'hidden',
  'iglob',
  'ignore-case',
  'include-zero',
  'invert-match',
  'json',
  'line-buffered',
  'line-number',
  'line-regexp',
  'max-columns',
  'max-columns-preview',
  'max-count',
  'max-depth',
  'max-filesize',
  'maxdepth',
  'mmap',
  'multiline',
  'multiline-dotall',
  'no-config',
  'no-filename',
  'no-heading',
  'no-ignore',
  'no-ignore-dot',
  'no-ignore-exclude',
  'no-ignore-global',
  'no-ignore-parent',
  'no-ignore-vcs',
  'no-line-number',
  'no-messages',
  'no-mmap',
  'no-unicode',
  'null',
  'null-data',
  'one-file-system',
  'only-matching',
  'passthru',
  'path-separator',
  'pcre2',
  'pretty',
  'quiet',
  'regexp',
  'replace',
  'smart-case',
  'sort',
  'sortr',
  'stats',
  'text',
  'threads',
  'trim',
  'type',
  'type-list',
  'type-not',
  'unicode',
  'unrestricted',
  'version',
  'vimgrep',
  'with-filename',
  'word-regexp',
]);

const FD_LONG = new Set([
  'absolute-path',
  'and',
  'base-directory',
  'case-sensitive',
  'changed-after',
  'changed-before',
  'changed-within',
  'color',
  'exact-depth',
  'exclude',
  'extension',
  'fixed-strings',
  'follow',
  'full-path',
  'glob',
  'help',
  'hidden',
  'ignore-case',
  'max-depth',
  'max-results',
  'min-depth',
  'newer',
  'no-global-ignore-file',
  'no-ignore',
  'no-ignore-parent',
  'no-ignore-vcs',
  'no-require-git',
  'older',
  'one-file-system',
  'owner',
  'path-separator',
  'print0',
  'prune',
  'quiet',
  'regex',
  'search-path',
  'show-errors',
  'size',
  'strip-cwd-prefix',
  'threads',
  'type',
  'unrestricted',
  'version',
]);

// Ripgrep -z runs decompression programs; fd -x and -X run commands and -l runs ls.
const RG_UNSAFE_SHORT = new Set(['z']);
const FD_UNSAFE_SHORT = new Set(['x', 'X', 'l']);

const GIT_READ_ONLY_SUBCOMMANDS = new Set([
  'status',
  'diff',
  'log',
  'show',
  'rev-parse',
  'ls-files',
]);

// Git accepts any unambiguous prefix of a long option, so a dangerous option is matched by every
// prefix of its name.
const GIT_DANGEROUS = ['--output', '--ext-diff', '--textconv', '--exec', '--open-files-in-pager'];

const abbreviatesDangerous = (name: string): boolean =>
  name.length >= 3 &&
  GIT_DANGEROUS.some((dangerous) => dangerous.startsWith(name) || name.startsWith(dangerous));

const flagsAreSafe = (
  tokens: readonly string[],
  allowedLong: ReadonlySet<string>,
  unsafeShort: ReadonlySet<string>,
): boolean =>
  tokens.every((token) => {
    if (token === '--' || !token.startsWith('-') || token === '-') {
      return true;
    }

    if (token.startsWith('--')) {
      const name = token.slice(2).split('=')[0] ?? '';

      return allowedLong.has(name) || (name.startsWith('no-') && allowedLong.has(name.slice(3)));
    }

    return !token
      .slice(1)
      .split('')
      .some((letter) => unsafeShort.has(letter));
  });

const gitReadOnly = (options: readonly string[]): boolean =>
  GIT_READ_ONLY_SUBCOMMANDS.has(options[0] ?? '') &&
  options.every((token) => {
    if (!token.startsWith('--')) {
      // `-o` is an output option of some git diff front ends.
      return !/^-[a-zA-Z]*o(?:=|$)/u.test(token);
    }

    return !abbreviatesDangerous(token.split('=')[0] ?? '');
  });

// A positive grammar for line selection. Do not infer that every sed
// invocation which passed the independent shell policy is side-effect free.
const printRanges = (script: string): boolean =>
  script
    .split(/[;\n]/u)
    .every((part) => /^(?:(?:\d+|\$)(?:,(?:\d+|\$))?)?[pPq=]$/u.test(part.trim()));

const sedReads = (args: readonly string[]): boolean => {
  let index = 0;

  while (/^(?:-[nEr]+|--quiet|--silent)$/u.test(args[index] ?? '')) {
    index += 1;
  }

  if (args[index] === '-e') {
    while (args[index] === '-e') {
      if (!printRanges(args[index + 1] ?? '')) {
        return false;
      }

      index += 2;
    }
  } else {
    if (!printRanges(args[index] ?? '')) {
      return false;
    }

    index += 1;
  }

  // GNU option permutation can move a script or an in-place flag past a file.
  return args.slice(index).every((arg) => !arg.startsWith('-') || arg === '-');
};

const METADATA = new Set([
  'stat',
  'realpath',
  'readlink',
  'dirname',
  'basename',
  'uname',
  'id',
  'whoami',
]);

const CHECKED_OPTIONS = new Set(['rg', 'fd', 'git', 'sed', 'command', 'sort', 'df', 'du', 'date']);

const printOptions = (options: readonly string[], flags: RegExp): boolean =>
  options.every(
    (word) => !word.startsWith('-') || word === '-' || word === '--' || flags.test(word),
  );

const summaryRead = (name: string, args: readonly string[]): boolean => {
  switch (name) {
    case 'sed': {
      return sedReads(args);
    }

    case 'command': {
      return (
        (args[0] === '-v' || args[0] === '-V') &&
        args.length > 1 &&
        args.slice(1).every((word) => !word.startsWith('-'))
      );
    }

    case 'sort': {
      return printOptions(args, /^-[bcdfghimMnrsuV]+$/u);
    }

    case 'df':
    case 'du': {
      return printOptions(args, /^-[ahklsmPTHx]+$/u);
    }

    case 'date': {
      const offset = args[0] === '-u' ? 1 : 0;

      return (
        args.length === offset ||
        (args.length === offset + 1 && args[offset]?.startsWith('+') === true)
      );
    }

    default: {
      return METADATA.has(name);
    }
  }
};

// A glob or brace expansion under a fixed directory cannot produce an
// option, even when a matching entry starts with a dash. Exclude shell
// substitutions, whitespace, escaping and zsh glob qualifiers.
const directoryPattern =
  /^(?:\/|(?:\.{1,2}|[\w][\w.-]*)\/)(?:[\w.@/*?+-]|\{[\w./-]+(?:,[\w./-]+)+\})+$/u;

const strictReadOnly = (command: ShellInvocation, name: string): boolean => {
  if (!CHECKED_OPTIONS.has(name) && !METADATA.has(name)) {
    return false;
  }

  const search = name === 'rg' || name === 'fd';

  if (
    command.words.some(
      (word, index) =>
        word.kind !== 'literal' &&
        !(index > 0 && search && word.kind === 'dynamic' && directoryPattern.test(word.source)),
    )
  ) {
    return false;
  }

  const options = command.tokens.slice(1);

  switch (name) {
    case 'rg': {
      return flagsAreSafe(options, RG_LONG, RG_UNSAFE_SHORT);
    }

    case 'fd': {
      return flagsAreSafe(options, FD_LONG, FD_UNSAFE_SHORT);
    }

    case 'git': {
      return gitReadOnly(options);
    }

    default: {
      return summaryRead(name, options);
    }
  }
};

export { strictReadOnly };
