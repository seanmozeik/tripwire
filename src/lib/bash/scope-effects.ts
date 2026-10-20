import type { ShellDiagnosticKind, ShellInvocation, ShellWord, SourceRange } from './types';
import type { Environment } from './values';

type DiagnosticSink = (kind: ShellDiagnosticKind, message: string, range: SourceRange) => void;

/** Variables a function call changed, added to the names it already wrote on earlier calls. */
const collectFunctionWrites = (
  written: Set<string>,
  before: ReadonlyMap<string, ShellWord>,
  after: Environment,
  excluded: ReadonlySet<string>,
): Set<string> => {
  for (const [variable, word] of after.bindings) {
    const previous = before.get(variable);

    if (
      !excluded.has(variable) &&
      !/^[0-9]+$/u.test(variable) &&
      (previous?.kind !== word.kind ||
        previous.value !== word.value ||
        previous.segmentTemplate !== word.segmentTemplate ||
        JSON.stringify(previous.candidates) !== JSON.stringify(word.candidates) ||
        JSON.stringify(previous.listSources) !== JSON.stringify(word.listSources))
    ) {
      written.add(variable);
    }
  }

  for (const variable of before.keys()) {
    if (!excluded.has(variable) && !/^[0-9]+$/u.test(variable) && !after.bindings.has(variable)) {
      written.add(variable);
    }
  }

  return written;
};

const defineAliases = (
  invocation: ShellInvocation,
  environment: Environment,
  addDiagnostic: DiagnosticSink,
): void => {
  for (const word of invocation.words.slice(1)) {
    if (word.kind === 'literal') {
      const equalsIndex = word.value.indexOf('=');

      if (equalsIndex !== -1) {
        const name = word.value.slice(0, equalsIndex);

        if (/^[A-Za-z_][A-Za-z0-9_]*$/u.test(name)) {
          environment.aliases.set(name, word.value.slice(equalsIndex + 1));
        } else {
          addDiagnostic('alias', `Invalid alias name: ${name}`, word.range);
        }
      }
    } else {
      addDiagnostic('alias', 'An alias definition is computed at runtime.', word.range);
    }
  }
};

const removeAliases = (
  invocation: ShellInvocation,
  environment: Environment,
  activeAliases: Set<string>,
): void => {
  if (invocation.tokens.includes('-a')) {
    environment.aliases.clear();

    return;
  }

  for (const word of invocation.words.slice(1)) {
    if (word.kind === 'literal') {
      environment.aliases.delete(word.value);
      activeAliases.delete(word.value);
    }
  }
};

export { collectFunctionWrites, defineAliases, removeAliases };
