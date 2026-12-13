import type { ShellInvocation, ShellProgram } from '../bash';
import { standardExecutable } from '../bash/heads';
import { interpreterInput } from '../code/carriers';
import { commandName } from '../code/interpreter/names';
import type { InlineReads } from '../code/interpreter/read-only';
import { strictReadOnly } from './read-only-commands';

const READ_ONLY_MISE_SUBCOMMANDS = new Set([
  'ls',
  'list',
  'current',
  'where',
  'which',
  'version',
  'doctor',
  'trust',
]);

// Search and listing commands cannot rewrite the mise config that startup inspection read.
// Flags that run another program or write a file stay unsafe.
const READ_ONLY_COMMANDS = new Set([
  'cd',
  'pwd',
  'printf',
  'echo',
  'true',
  'false',
  'ls',
  'head',
  'tail',
  'wc',
  'cat',
  'grep',
  'cut',
  'tr',
  'test',
  '[',
  'sleep',
  'which',
]);

// `mise exec` runs another program that is inspected on its own, and the listed subcommands only
// read. Every other subcommand (`use`, `set`, `config`, `run`, `install`, `trust --all`) can write
// the configuration that startup inspection read.
const MISE_VALUE_OPTIONS = new Set(['-C', '--cd', '-j', '--jobs', '-E', '--env']);

// The first word after the global mise options.
const miseSubcommand = (command: ShellInvocation): string => {
  const words = command.words.map((word) => word.value);

  for (let index = 1; index < words.length; index += 1) {
    const word = words[index] ?? '';

    if (!word.startsWith('-')) {
      return word;
    }

    index += MISE_VALUE_OPTIONS.has(word) ? 1 : 0;
  }

  return '';
};

const miseBenign = (command: ShellInvocation): boolean => {
  if (commandName(command.head) !== 'mise' || !standardExecutable(command)) {
    return false;
  }

  const subcommand = miseSubcommand(command);

  return READ_ONLY_MISE_SUBCOMMANDS.has(subcommand) || subcommand === 'exec' || subcommand === 'x';
};

const readOnlyCommand = (command: ShellInvocation): boolean => {
  const name = commandName(command.head);

  return (
    name === command.head &&
    standardExecutable(command) &&
    (READ_ONLY_COMMANDS.has(name) || strictReadOnly(command, name))
  );
};

const WRITE_REDIRECTS = new Set(['>', '>>', '>&', '<>', '&>', '&>>', '>|']);

const harmlessRedirect = (redirect: ShellProgram['redirects'][number]): boolean =>
  redirect.target.kind === 'literal' &&
  (redirect.target.value === '/dev/null' ||
    (redirect.op === '>&' && /^(?:\d+-?|-)$/u.test(redirect.target.value)));

const programWritesByRedirect = (program: ShellProgram, before?: ShellInvocation): boolean => {
  const relevant = (redirect: ShellProgram['redirects'][number]): boolean =>
    WRITE_REDIRECTS.has(redirect.op) &&
    !harmlessRedirect(redirect) &&
    (before?.sequential !== true ||
      redirect.beforeInvocationId === undefined ||
      redirect.beforeInvocationId <= before.id);

  return (
    program.redirects.some(relevant) ||
    program.invocations.some((command) => command.redirects.some(relevant))
  );
};

// A background job and its pipeline peers can start after a later command.
// Local modules also depend on every other writer in the program.
const earlierWriter = (
  program: ShellProgram,
  invocation: ShellInvocation,
  scope: 'any' | 'earlier',
  reads?: InlineReads,
): string | null => {
  if (programWritesByRedirect(program, scope === 'earlier' ? invocation : undefined)) {
    return 'a shell redirect';
  }

  for (const command of program.invocations) {
    const relevant =
      scope === 'any' ||
      command.id < invocation.id ||
      invocation.background === true ||
      (invocation.pipeline !== undefined && invocation.pipeline.id === command.pipeline?.id);

    if (relevant && command.id !== invocation.id) {
      const harmless = miseBenign(command) || readOnlyCommand(command);

      if (
        (!harmless || interpreterInput(command).kind === 'source') &&
        reads?.check(command) !== true
      ) {
        return command.head;
      }
    }
  }

  return null;
};

export {
  earlierWriter,
  miseBenign,
  programWritesByRedirect,
  READ_ONLY_MISE_SUBCOMMANDS,
  readOnlyCommand,
  WRITE_REDIRECTS,
};
