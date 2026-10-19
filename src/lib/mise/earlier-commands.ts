import type { ShellInvocation, ShellProgram } from '../bash';
import { interpreterInput } from '../code/carriers';
import { commandName } from '../code/interpreter/names';
import { strictReadOnly } from './read-only-commands';

// Commands that cannot rewrite mise config and cannot run another program. Redirects are
// checked separately. `mise` is handled by subcommand below.
const HARMLESS_COMMANDS = new Set(['cd', 'pwd', 'printf', 'echo', 'true', 'false']);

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
  'ls',
  'head',
  'tail',
  'wc',
  'cat',
  'grep',
  'rg',
  'fd',
  'cut',
  'tr',
  'test',
  '[',
  'sleep',
  'which',
  'git',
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
  if (commandName(command.head) !== 'mise') {
    return false;
  }

  const subcommand = miseSubcommand(command);

  return READ_ONLY_MISE_SUBCOMMANDS.has(subcommand) || subcommand === 'exec' || subcommand === 'x';
};

const readOnlyCommand = (command: ShellInvocation): boolean => {
  const name = commandName(command.head);

  if (!READ_ONLY_COMMANDS.has(name) || name !== command.head) {
    return false;
  }

  return ['rg', 'fd', 'git'].includes(name) ? strictReadOnly(command, name) : true;
};

const WRITE_REDIRECTS = new Set(['>', '>>', '>&', '<>', '&>', '&>>', '>|']);

const harmlessRedirect = (redirect: ShellProgram['redirects'][number]): boolean =>
  redirect.target.kind === 'literal' &&
  (redirect.target.value === '/dev/null' ||
    (redirect.op === '>&' && /^(?:\d+-?|-)$/u.test(redirect.target.value)));

const programWritesByRedirect = (program: ShellProgram): boolean =>
  [...program.redirects, ...program.invocations.flatMap((command) => command.redirects)].some(
    (redirect) => WRITE_REDIRECTS.has(redirect.op) && !harmlessRedirect(redirect),
  );

// The first command in the program that can write a file, or a redirect that does. Inline source
// counts as a writer; wrapper heads such as mise do not. By default only commands before
// `invocation` count; `any` also counts commands after it, which can run at the same time in a
// pipeline or a background job.
const earlierWriter = (
  program: ShellProgram,
  invocation: ShellInvocation,
  scope: 'any' | 'earlier' = 'earlier',
): string | null => {
  if (programWritesByRedirect(program)) {
    return 'a shell redirect';
  }

  const others = program.invocations.filter((command) =>
    scope === 'any' ? command.id !== invocation.id : command.id < invocation.id,
  );

  const writer = others.find(
    (command) =>
      !miseBenign(command) && !HARMLESS_COMMANDS.has(command.head) && !readOnlyCommand(command),
  );

  if (writer !== undefined) {
    return writer.head;
  }

  return others.find((command) => interpreterInput(command).kind === 'source')?.head ?? null;
};

export {
  earlierWriter,
  HARMLESS_COMMANDS,
  miseBenign,
  programWritesByRedirect,
  READ_ONLY_MISE_SUBCOMMANDS,
  readOnlyCommand,
  WRITE_REDIRECTS,
};
