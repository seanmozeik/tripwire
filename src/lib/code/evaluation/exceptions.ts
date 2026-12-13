import type { SyntaxNode } from '@lezer/common';

import { joinedDirectories, type WorkingDirectory } from '../../working-directories';
import { Flow, type ControlContext, type EvaluationSnapshot } from '../control';
import { data } from '../data';
import { children, failInspection } from '../syntax';

// A handler may see the state after any prefix, including changes in a called
// function. Only watch scopes that existed on entry. Recording writes avoids
// taking a full snapshot after every expression in a successful try block.
class ExceptionPaths {
  readonly #active = new Set<{ cwd: WorkingDirectory }>();

  changeDirectory(cwd: WorkingDirectory): void {
    for (const handler of this.#active) {
      handler.cwd = joinedDirectories([handler.cwd, cwd]);
    }
  }

  capture(before: EvaluationSnapshot, visit: () => void): EvaluationSnapshot {
    const handler = { cwd: before.cwd };

    const scopes = new Map(
      [...before.scopes].map(([scope, bindings]) => [scope, new Map(bindings)]),
    );

    this.#active.add(handler);

    for (const [scope, values] of scopes) {
      scope.observeWrites(values);
    }

    try {
      visit();

      return { scopes, cwd: handler.cwd, flow: Flow.normal };
    } finally {
      this.#active.delete(handler);

      for (const [scope, values] of scopes) {
        scope.stopObservingWrites(values);
      }
    }
  }
}

interface TryPaths {
  readonly body: SyntaxNode;
  readonly handlers: readonly (() => void)[];
  readonly otherwise?: SyntaxNode | undefined;
  readonly cleanup?: SyntaxNode | undefined;
}

const inspectCleanup = (
  body: SyntaxNode,
  state: EvaluationSnapshot,
  context: ControlContext,
): EvaluationSnapshot => {
  context.restore({ ...state, flow: Flow.normal });
  context.statement(body);
  const after = context.snapshot();
  const inherited = (after.flow & Flow.normal) > 0 ? state.flow : 0;

  return { ...after, flow: (after.flow & ~Flow.normal) | inherited };
};

const inspectTryPaths = (paths: TryPaths, context: ControlContext): void => {
  const { body, handlers, otherwise, cleanup } = paths;

  const failure = context.exceptional(() => {
    context.statement(body);
  });

  const normal = context.snapshot();
  const outcomes: EvaluationSnapshot[] = [];
  const abrupt = [failure];

  const branch = (visit: () => void): void => {
    if (cleanup === undefined) {
      visit();
    } else {
      abrupt.push(context.exceptional(visit));
    }

    outcomes.push(context.snapshot());
  };

  for (const handler of handlers) {
    context.restore(failure);
    branch(handler);
  }

  if (otherwise === undefined) {
    outcomes.push(normal);
  } else {
    context.restore(normal);
    branch(() => {
      context.statement(otherwise);
    });
  }

  if (cleanup === undefined) {
    context.join(outcomes);
  } else {
    context.join(abrupt);
    outcomes.push({ ...context.snapshot(), flow: Flow.raise });
    context.join(outcomes.map((state) => inspectCleanup(cleanup, state, context)));
  }
};

const inspectJavascriptTry = (node: SyntaxNode, context: ControlContext): void => {
  const body = node.getChild('Block');
  const handler = node.getChild('CatchClause');
  const cleanup = node.getChild('FinallyClause')?.getChild('Block');

  if (body === null || (handler === null && (cleanup === undefined || cleanup === null))) {
    return failInspection('Incomplete try statement.');
  }

  const handlers: (() => void)[] = [];

  if (handler !== null) {
    handlers.push(() => {
      for (const field of children(handler)) {
        if (field.name === 'VariableDefinition') {
          context.bindings.set(context.text(field), data);
        } else if (field.name === 'Block') {
          context.statement(field);
        } else if (!['catch', '(', ')'].includes(field.name)) {
          failInspection('Catch bindings require a simple identifier.');
        }
      }
    });
  }

  inspectTryPaths({ body, handlers, cleanup: cleanup ?? undefined }, context);
};

export { ExceptionPaths, inspectTryPaths, inspectJavascriptTry };
