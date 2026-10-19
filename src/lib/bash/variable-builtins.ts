import { forgetPositionalsAfterShift, forgetsEveryVariable } from './analyze-helpers';
import {
  assignedNameOf,
  dynamicBinding,
  restoreDeclaredBinding,
  variableWriteTargets,
} from './bindings';
import { forgetSourcedTemporaryDirectory, mayMutateHomeIndirectly } from './state-effects';
import { noteTempHazard } from './temp-taint';
import type { ShellDiagnosticKind, ShellInvocation, SourceRange } from './types';
import type { Environment } from './values';
import { skipHeadRenamingPrefix } from './wrappers';

/** Analyzer state that variable builtins report into. */
interface VariableBuiltinSink {
  readonly addDiagnostic: (kind: ShellDiagnosticKind, message: string, range: SourceRange) => void;
  readonly environmentAssignments: Set<string>;
  readonly currentFunctionLocals: () => Set<string> | undefined;
  readonly noteLastPipe: () => void;
}

// Builtins that run unread source, fire a trap, or assign through a name reference can change
// Any variable; the AST does not expose their destinations.
const forgetsVariables = (
  invocation: ShellInvocation,
  environment: Environment,
  sink: VariableBuiltinSink,
): boolean => {
  if (invocation.head === 'shopt' && invocation.tokens.includes('lastpipe')) {
    sink.noteLastPipe();
  }

  if (!forgetsEveryVariable(invocation)) {
    return false;
  }

  for (const [name, word] of environment.bindings) {
    environment.bindings.set(name, dynamicBinding(word));
  }

  environment.temps.clear();

  if (['source', '.'].includes(invocation.head)) {
    environment.bindings.delete('HOME');
  }

  // A name-reference declaration still records its own assignments below.
  return !['declare', 'typeset', 'local', 'export', 'readonly'].includes(invocation.head);
};

const applyVariableWrite = (
  invocation: ShellInvocation,
  environment: Environment,
  sink: VariableBuiltinSink,
): boolean => {
  const targets = variableWriteTargets(invocation);

  if (targets === null) {
    return false;
  }

  for (const target of targets) {
    const name = assignedNameOf(target);

    if (target.kind !== 'literal' || name !== target.value) {
      sink.addDiagnostic(
        'dynamic-shell-source',
        'A computed environment variable name can change how later commands execute.',
        target.range,
      );
    } else {
      environment.temps.delete(name);
      environment.bindings.set(name, dynamicBinding(target));
      sink.environmentAssignments.add(name);
    }
  }

  return true;
};

const applyVariableBuiltin = (
  invocation: ShellInvocation,
  environment: Environment,
  sink: VariableBuiltinSink,
): void => {
  if (
    invocation.head === 'export' &&
    invocation.flags.some((flag) => flag === '-f' || /^-[^-]*f/u.test(flag))
  ) {
    sink.addDiagnostic(
      'function',
      'Exported functions can execute in a nested shell outside the local call binding.',
      invocation.range,
    );
  }

  if (['command', 'builtin'].includes(invocation.head)) {
    const words = invocation.words.slice(skipHeadRenamingPrefix(invocation));
    const [head] = words;

    if (head?.kind === 'literal') {
      applyVariableBuiltin({ ...invocation, head: head.value, words }, environment, sink);
    }

    return;
  }

  noteTempHazard(invocation, environment.taint);
  forgetPositionalsAfterShift(invocation, environment);

  if (mayMutateHomeIndirectly(invocation)) {
    environment.bindings.delete('HOME');
  }

  forgetSourcedTemporaryDirectory(invocation, environment);

  if (forgetsVariables(invocation, environment, sink)) {
    return;
  }

  if (applyVariableWrite(invocation, environment, sink)) {
    return;
  }

  if (invocation.head === 'unset') {
    for (const word of invocation.words.slice(1)) {
      if (/^[A-Za-z_][A-Za-z0-9_]*$/u.test(word.value)) {
        environment.temps.delete(word.value);
        environment.bindings.delete(word.value);
      }
    }

    return;
  }

  if (!['export', 'readonly', 'declare', 'typeset', 'local'].includes(invocation.head)) {
    return;
  }

  const functionLocals = sink.currentFunctionLocals();

  for (const word of invocation.words.slice(1)) {
    const name = assignedNameOf(word);

    if (name === undefined && word.kind === 'dynamic') {
      sink.addDiagnostic(
        'dynamic-shell-source',
        'A computed environment variable name can change how later commands execute.',
        word.range,
      );
    }

    if (name !== undefined) {
      sink.environmentAssignments.add(name);

      if (invocation.head === 'local') {
        functionLocals?.add(name);
      }

      const previous = environment.bindings.get(name);
      environment.temps.delete(name);
      environment.bindings.delete(name);
      restoreDeclaredBinding(invocation, word, previous, environment);
    }
  }
};

export { applyVariableBuiltin, type VariableBuiltinSink };
