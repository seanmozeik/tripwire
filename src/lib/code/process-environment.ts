import path from 'node:path';

import { isBenignEnvironmentName } from './environment-names';

// A child process started from inline code is judged by the shell policy, which allows `env`,
// `printenv`, and `echo $NAME` on their own. Inline code has its own, narrower rule for reading
// the environment (a shared allowlist of ordinary names), so a child process may not read what
// the inline source itself could not.

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash']);

const DECLARERS = new Set(['declare', 'typeset', 'local', 'readonly']);

const FILE_READERS = new Set([
  'cat',
  'head',
  'tail',
  'strings',
  'xxd',
  'od',
  'hexdump',
  'less',
  'more',
  'grep',
  'rg',
  'cut',
  'tr',
  'awk',
  'sed',
  'base64',
  'tee',
  'cp',
  'dd',
]);

const PROC_ENVIRON = /\/proc\/(?:[^/\s]+)\/environ/u;
const REFERENCE = /\$\{?[!#]?(?<name>[A-Za-z_][A-Za-z0-9_]*)/gu;

const ASSIGNMENT = /(?:^|[\s;&|(])(?<name>[A-Za-z_][A-Za-z0-9_]*)=/gu;

const isAssignment = (word: string): boolean => /^[A-Za-z_][A-Za-z0-9_]*=/u.test(word);

const referencedNames = (command: string): string[] =>
  [...command.matchAll(REFERENCE)].flatMap((match) => match.groups?.['name'] ?? []);

const assignedNames = (command: string): Set<string> =>
  new Set([...command.matchAll(ASSIGNMENT)].flatMap((match) => match.groups?.['name'] ?? []));

// A shell string can read a variable by name, by indirection, or through a command. Reading a
// name the string assigns itself is not an environment read.
const shellStringReason = (command: string): string | null => {
  const assigned = assignedNames(command);

  for (const name of referencedNames(command)) {
    if (!assigned.has(name) && !isBenignEnvironmentName(name) && !/^\d+$/u.test(name)) {
      return `reads the environment variable ${name}`;
    }
  }

  if (/\$\{!/u.test(command) || /\$\{[A-Za-z_]\w*[*@]\}/u.test(command)) {
    return 'expands environment variable names';
  }

  const parts = command.split(/[;&|\n()`]|\$\(/u);

  for (const part of parts) {
    const words = part
      .trim()
      .split(/\s+/u)
      .filter((word) => word !== '');

    if (words.length > 0) {
      const reason = argvReason(words);

      if (reason !== null) {
        return reason;
      }
    }
  }

  return null;
};

const stripAssignments = (argv: readonly string[]): readonly string[] => {
  let index = 0;

  while (index < argv.length && isAssignment(argv[index] ?? '')) {
    index += 1;
  }

  return argv.slice(index);
};

const envCommand = (argv: readonly string[]): readonly string[] | null => {
  // Skip env's options and assignments; what remains is the command it runs, if any.
  let index = 1;

  while (index < argv.length) {
    const word = argv[index] ?? '';

    if (word === '-u' || word === '-C' || word === '-S' || word === '-P') {
      index += 2;
    } else if (word.startsWith('-') || isAssignment(word)) {
      index += 1;
    } else {
      return argv.slice(index);
    }
  }

  return null;
};

const dumpsVariables = (head: string, args: readonly string[]): boolean => {
  if (head === 'export') {
    return args.every((arg) => arg.startsWith('-'));
  }

  if (head === 'set') {
    return args.every((arg) => arg === '-x' || arg === '-p' || arg === '+x');
  }

  if (DECLARERS.has(head)) {
    return args.every((arg) => /^-[a-zA-Z]*[xp]/u.test(arg));
  }

  return head === 'compgen' && args.some((arg) => /^-[a-zA-Z]*[ev]/u.test(arg));
};

// Why a process argument vector reads the environment beyond the shared allowlist, or null.
const argvReason = (input: readonly string[]): string | null => {
  const argv = stripAssignments(input);
  const [command] = argv;

  if (command === undefined) {
    return null;
  }

  const head = path.posix.basename(command).toLowerCase();
  const args = argv.slice(1);

  if (head === 'env') {
    const child = envCommand(argv);

    return child === null ? 'prints the whole environment' : argvReason(child);
  }

  if (head === 'printenv') {
    return args
      .filter((arg) => !arg.startsWith('-'))
      .every((arg) => isBenignEnvironmentName(arg)) && args.some((arg) => !arg.startsWith('-'))
      ? null
      : 'prints the environment';
  }

  if (dumpsVariables(head, args)) {
    return 'prints the shell variables';
  }

  if (FILE_READERS.has(head) && args.some((arg) => PROC_ENVIRON.test(arg))) {
    return 'reads /proc/<pid>/environ';
  }

  if (SHELLS.has(head)) {
    const script = args.findIndex((arg) => /^-[a-zA-Z]*c[a-zA-Z]*$/u.test(arg));
    const source = script === -1 ? undefined : args[script + 1];

    return source === undefined ? null : shellStringReason(source);
  }

  return null;
};

const processEnvironmentReason = (argv: readonly string[], stdin?: string): string | null => {
  const shell = SHELLS.has(path.posix.basename(argv[0] ?? '').toLowerCase());

  const reason =
    argvReason(argv) ?? (shell && stdin !== undefined ? shellStringReason(stdin) : null);

  return reason === null
    ? null
    : `The process ${reason}. Inline code may read only ordinary environment names (HOME, PATH, LANG, ...) by literal name.`;
};

export { processEnvironmentReason };
