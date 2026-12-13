import type { ShellProgram, ShellWord } from '../../bash';
import type { CodeEffect } from '../types';

type PrepareCommand = (command: string, cwd: string | null) => ShellProgram | null;

const isRepository = (slug: string): boolean =>
  /^[A-Za-z\d][A-Za-z\d-]{0,38}\/[A-Za-z\d_][A-Za-z\d_.-]{0,99}$/u.test(slug);

const POSITIVE = /^[1-9]\d{0,18}$/u;
const JSON_FIELDS = /^[A-Za-z][A-Za-z\d]*(?:,[A-Za-z][A-Za-z\d]*)*$/u;
const LABEL = /^[\p{L}\p{N}_][\p{L}\p{N}_ :./&()+—-]{0,190}$/u;

// Only field selection, slicing, object keys and splitting a line. A filter
// that names a module, reads input or consults the environment needs review.
const projection = (source: string): boolean => {
  if (source.length === 0 || source.length > 2048) {
    return false;
  }

  const token = /\s+|\.[A-Za-z_]\w*|[A-Za-z_]\w*\s*:|split\("(?:\\n|\n| )"\)|\d+|[{}()[\]:,|]/uy;

  while (token.lastIndex < source.length) {
    if (!token.test(source)) {
      return false;
    }
  }

  return true;
};

const apiRead = (argv: readonly string[]): boolean => {
  const [target = '', flag, filter] = argv.slice(2);
  const [, owner, repo, ...segments] = target.replace(/^\//u, '').split('/');

  if (
    !/^\/?repos\//u.test(target) ||
    owner === undefined ||
    repo === undefined ||
    !isRepository([owner, repo].join('/')) ||
    segments.some(
      (part) =>
        !/^[A-Za-z\d_.-]+(?:\?ref=[A-Za-z\d_.-]+)?$/u.test(part) || part === '..' || part === '.',
    )
  ) {
    return false;
  }

  return (
    argv.length === 3 ||
    (argv.length === 5 &&
      (flag === '--jq' || flag === '-q') &&
      filter !== undefined &&
      projection(filter))
  );
};

const optionValue = (group: string, sub: string, key: string, value: string): boolean => {
  switch (key) {
    case '--repo': {
      return isRepository(value);
    }

    case '--json': {
      return JSON_FIELDS.test(value);
    }

    case '--limit': {
      return sub === 'list' && POSITIVE.test(value);
    }

    case '--state': {
      return (
        sub === 'list' && group !== 'run' && ['open', 'closed', 'merged', 'all'].includes(value)
      );
    }

    case '--workflow':
    case '--event':
    case '--branch': {
      return sub === 'list' && group === 'run' && LABEL.test(value);
    }

    default: {
      return false;
    }
  }
};

const READ_ALIASES = new Map([
  ['-R', '--repo'],
  ['-L', '--limit'],
  ['-w', '--workflow'],
  ['-b', '--branch'],
]);

const readOption = (arg: string, next: string | undefined) => {
  const equals = arg.startsWith('--') ? arg.indexOf('=') : -1;
  const flag = equals < 0 ? arg : arg.slice(0, equals);

  return {
    key: READ_ALIASES.get(flag) ?? flag,
    value: equals < 0 ? next : arg.slice(equals + 1),
    extra: equals < 0 ? 1 : 0,
  };
};

const explicitRead = (argv: readonly string[]): boolean => {
  const [head, group = '', sub = ''] = argv;

  if (head !== 'gh') {
    return false;
  }

  if (group === 'api') {
    return apiRead(argv);
  }

  if (!['pr', 'run', 'issue'].includes(group) || !['list', 'view'].includes(sub)) {
    return false;
  }

  const seen = new Set<string>();
  let id = false;

  for (let index = 3; index < argv.length; index += 1) {
    const arg = argv[index] ?? '';

    if (sub === 'view' && !id && POSITIVE.test(arg)) {
      id = true;
    } else {
      const { key, value, extra } = readOption(arg, argv[index + 1]);

      if (value === undefined || seen.has(key) || !optionValue(group, sub, key, value)) {
        return false;
      }

      seen.add(key);
      index += extra;
    }
  }

  return seen.has('--repo') && (sub === 'list' || id);
};

const literalWord = (word: ShellWord): boolean =>
  word.kind === 'literal' &&
  (/^[A-Za-z\d_.,:/=-]+$/u.test(word.source) ||
    /^'[^']*'$/u.test(word.source) ||
    /^"[^"$\u0060\\!]*"$/u.test(word.source));

const shellRead = (command: string, prepare?: PrepareCommand): boolean => {
  const program = prepare?.(command, null);
  const invocation = program?.invocations[0];

  if (
    program === null ||
    program === undefined ||
    invocation === undefined ||
    program.hasBypass ||
    program.diagnostics.length !== 0 ||
    program.invocations.length !== 1 ||
    program.redirects.length !== 0 ||
    invocation.synthetic ||
    invocation.startup.kind !== 'direct'
  ) {
    return false;
  }

  // Even a single AST invocation can have an assignment prefix, a redirect
  // on a surrounding group or a background operator. Account for every byte.
  let end = 0;

  for (const word of invocation.words) {
    if (!literalWord(word) || !/^[ \t]*$/u.test(command.slice(end, word.range.start))) {
      return false;
    }

    ({ end } = word.range);
  }

  return /^[ \t\n]*$/u.test(command.slice(end)) && explicitRead(invocation.tokens);
};

// This proves only that gh needs no local repository or path. The child
// still goes through the complete shell policy, including custom block rules.
const repositoryRead = (operation: CodeEffect, prepare?: PrepareCommand): boolean => {
  if (operation.kind === 'shell') {
    return shellRead(operation.command, prepare);
  }

  if (operation.kind !== 'process' || operation.stdin !== undefined) {
    return false;
  }

  const { argv } = operation;

  if (argv.length === 3 && argv[0] === '/bin/sh' && argv[1] === '-c') {
    return shellRead(argv[2] ?? '', prepare);
  }

  return explicitRead(argv);
};

export { isRepository, repositoryRead };

export type { PrepareCommand };
