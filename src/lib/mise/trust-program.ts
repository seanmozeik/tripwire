import type { ShellInvocation, ShellProgram } from '../bash';
import { standardExecutable } from '../bash/heads';
import { interpreterInput } from '../code/carriers';
import { commandName } from '../code/interpreter/names';
import {
  programWritesByRedirect,
  READ_ONLY_MISE_SUBCOMMANDS,
  readOnlyCommand,
} from './earlier-commands';

const isTrust = (invocation: ShellInvocation): boolean =>
  commandName(invocation.head) === 'mise' && invocation.words[1]?.value === 'trust';

const MISE_STATE_VARIABLE = /^(?:MISE_|__MISE|XDG_|HOME$)/u;

const earlierCommandCannotWrite = (command: ShellInvocation): boolean => {
  if (commandName(command.head) === 'mise') {
    return (
      standardExecutable(command) && READ_ONLY_MISE_SUBCOMMANDS.has(command.words[1]?.value ?? '')
    );
  }

  return readOnlyCommand(command) && interpreterInput(command).kind !== 'source';
};

// Trust is persistent. A program that writes mise config, runs an unknown program, or redirects
// output before `mise trust` can plant a config that passes the file inspection only before the
// write happens. Returns a denial reason, or null when the trust commands may proceed.
const miseTrustProgramReason = (program: ShellProgram): string | null => {
  const trusts = program.invocations.filter(isTrust);

  if (trusts.length === 0) {
    return null;
  }

  if (program.environmentAssignments?.some((name) => MISE_STATE_VARIABLE.test(name)) === true) {
    return 'mise trust cannot run in a program that assigns MISE_*, XDG_*, or HOME variables.';
  }

  if (programWritesByRedirect(program)) {
    return 'mise trust cannot run in a program that redirects output into a file.';
  }

  const first = Math.min(...trusts.map((invocation) => invocation.id));

  const earlier = program.invocations.find(
    (command) => command.id < first && !isTrust(command) && !earlierCommandCannotWrite(command),
  );

  return earlier === undefined
    ? null
    : `mise trust cannot follow ${earlier.head}, which can write mise config earlier in the same program. Run mise trust as its own command.`;
};

export { miseTrustProgramReason };
