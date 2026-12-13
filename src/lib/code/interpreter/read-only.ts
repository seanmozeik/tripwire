import type { ShellInvocation } from '../../bash';
import { standardExecutable } from '../../bash/heads';
import { STARTUP_VARIABLES } from '../../interpreter-startup';
import { analyzeCode } from '../analyze';
import { interpreterInput } from '../carriers';
import type { CodeReport } from '../types';
import { runtimeFamily } from './names';

const uncertainContext = (invocation: ShellInvocation): boolean =>
  invocation.startup.kind === 'unverified' ||
  [...invocation.bindings].some(
    ([name, binding]) =>
      STARTUP_VARIABLES.has(name) || (name === 'HOME' && binding.range.end !== 0),
  );

const inheritedHome = (invocation: ShellInvocation): string | null =>
  invocation.bindings.get('HOME')?.inherited === true ? (invocation.home ?? null) : null;

const DIRECT_FORMS = new Set(['-c', '-e', '-p', '--eval', '--print', '-']);

// A script operand, unknown wrapper, startup modifier or expanded argument
// can execute something other than the source in a single inspection.
const directSource = (command: ShellInvocation): boolean =>
  runtimeFamily(command.head) !== null &&
  standardExecutable(command) &&
  command.startup.kind === 'direct' &&
  command.cwdChoices === undefined &&
  DIRECT_FORMS.has(command.tokens[1] ?? '') &&
  command.words.every((word) => word.kind === 'literal') &&
  !uncertainContext(command);

const readOnly = (report: CodeReport): boolean =>
  report.gap === null &&
  report.operations.every(
    (operation) =>
      operation.kind === 'read' ||
      operation.kind === 'json-module' ||
      operation.kind === 'json-package',
  );

// A read-only effect summary never grants permission. Normal dispatch
// still judges every read, flag and redirect under its own policy.
class InlineReads {
  readonly #reports = new WeakMap<ShellInvocation, CodeReport | null>();
  #remaining = 32;
  #bytes = 131_072;

  cached(command: ShellInvocation | undefined): CodeReport | undefined {
    return command === undefined ? undefined : (this.#reports.get(command) ?? undefined);
  }

  remember(command: ShellInvocation, report: CodeReport): void {
    if (directSource(command) && readOnly(report)) {
      this.#reports.set(command, report);
    }
  }

  // Siblings in a pipeline or Promise.all can run before or after this
  // command. Bound the extra work and share the report with dispatch.
  check(command: ShellInvocation): boolean {
    const known = this.#reports.get(command);

    if (known !== undefined) {
      return known !== null;
    }

    this.#reports.set(command, null);

    if (!directSource(command) || this.#remaining <= 0) {
      return false;
    }

    const input = interpreterInput(command);

    if (
      input.kind !== 'source' ||
      (input.paths?.writes.length ?? 0) > 0 ||
      input.source.length > this.#bytes
    ) {
      return false;
    }

    this.#remaining -= 1;
    this.#bytes -= input.source.length;

    const report = analyzeCode(input.language, input.source, input.argv ?? [], command.cwd, {
      home: inheritedHome(command),
    });

    if (!readOnly(report)) {
      return false;
    }

    this.#reports.set(command, report);

    return true;
  }
}

export { inheritedHome, InlineReads, uncertainContext };
