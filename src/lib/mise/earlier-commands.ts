import type { ShellInvocation, ShellProgram } from '../bash';
import { interpreterInput } from '../code/carriers';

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

const GIT_READ_ONLY_SUBCOMMANDS = new Set([
  'status',
  'diff',
  'log',
  'show',
  'rev-parse',
  'ls-files',
]);

const readOnlyCommand = (command: ShellInvocation): boolean => {
  if (!READ_ONLY_COMMANDS.has(command.head)) {
    return false;
  }

  const options = command.tokens.slice(1);

  switch (command.head) {
    case 'rg': {
      return !options.some((token) => /^--(?:pre|hostname-bin)(?:=|$)/u.test(token));
    }

    case 'fd': {
      return !options.some((token) =>
        /^(?:-[a-zA-Z]*[xX][a-zA-Z]*|--exec(?:-batch)?(?:=|$))/u.test(token),
      );
    }

    case 'git': {
      return (
        GIT_READ_ONLY_SUBCOMMANDS.has(options[0] ?? '') &&
        !options.some((token) => /^--(?:output|ext-diff|textconv)(?:=|$)/u.test(token))
      );
    }

    default: {
      return true;
    }
  }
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

// The first command before `invocation` in the program that can write a file, or a redirect
// that does. Inline source counts as a writer; wrapper heads such as mise do not.
const earlierWriter = (program: ShellProgram, invocation: ShellInvocation): string | null => {
  if (programWritesByRedirect(program)) {
    return 'a shell redirect';
  }

  const writer = program.invocations.find(
    (command) =>
      command.id < invocation.id &&
      command.head !== 'mise' &&
      !HARMLESS_COMMANDS.has(command.head) &&
      !readOnlyCommand(command),
  );

  if (writer !== undefined) {
    return writer.head;
  }

  return (
    program.invocations.find(
      (command) => command.id < invocation.id && interpreterInput(command).kind === 'source',
    )?.head ?? null
  );
};

export {
  earlierWriter,
  HARMLESS_COMMANDS,
  programWritesByRedirect,
  READ_ONLY_MISE_SUBCOMMANDS,
  readOnlyCommand,
  WRITE_REDIRECTS,
};
