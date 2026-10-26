import type { SyntaxNode } from '@lezer/common';

import { isBuiltinException } from '../builtins';
import { Flow, forgetLoopWrites, type ControlContext, type EvaluationSnapshot } from '../control';
import { data, requireData } from '../data';
import { children, failInspection } from '../syntax';
import type { Value } from '../types';

interface TryClause {
  readonly kind: 'except' | 'else' | 'finally';
  readonly fields: readonly SyntaxNode[];
  readonly body: SyntaxNode;
}

const clauses = (parts: readonly SyntaxNode[]): readonly TryClause[] => {
  const result: TryClause[] = [];
  let start = 0;

  for (const [index, part] of parts.entries()) {
    if (part.name === 'Body') {
      const kind = parts[start]?.name;

      if (kind !== 'except' && kind !== 'else' && kind !== 'finally') {
        return failInspection('Unsupported try clause.');
      }

      result.push({ kind, fields: parts.slice(start + 1, index), body: part });
      start = index + 1;
    }
  }

  if (start !== parts.length) {
    return failInspection('Missing try clause body.');
  }

  return result;
};

const inspectHandler = (
  clause: TryClause,
  context: ControlContext,
  bind: (name: string, value: Value) => void,
): void => {
  for (const [index, field] of clause.fields.entries()) {
    if (clause.fields[index - 1]?.name === 'as') {
      bind(context.text(field), data);
    } else if (field.name !== 'as') {
      const value = context.evaluate(field);

      if (!isBuiltinException(value)) {
        requireData([value]);
      }
    }
  }

  context.statement(clause.body);
};

const inspectFinally = (
  body: SyntaxNode,
  states: readonly EvaluationSnapshot[],
  context: ControlContext,
): readonly EvaluationSnapshot[] =>
  states.map((state) => {
    context.restore({ ...state, flow: Flow.normal });
    context.statement(body);
    const after = context.snapshot();
    const inherited = (after.flow & Flow.normal) > 0 ? state.flow : 0;

    return { ...after, flow: (after.flow & ~Flow.normal) | inherited };
  });

const inspectPythonTry = (
  node: SyntaxNode,
  context: ControlContext,
  bind: (name: string, value: Value) => void,
): void => {
  const parts = children(node);
  const body = parts.find((part) => part.name === 'Body');

  if (body === undefined) {
    return failInspection('Missing try body.');
  }

  const before = context.snapshot();
  context.statement(body);
  let normal = context.snapshot();
  const handlers: EvaluationSnapshot[] = [];
  let finalBody: SyntaxNode | undefined;

  for (const clause of clauses(parts.slice(parts.indexOf(body) + 1))) {
    if (clause.kind === 'except') {
      context.restore(before);
      // A handler can start after any prefix of the try body. Forget its writes
      // without contaminating the successful exit from that body.
      forgetLoopWrites(body, context);
      context.restore({ ...context.snapshot(), flow: Flow.normal });
      inspectHandler(clause, context, bind);
      handlers.push(context.snapshot());
    } else if (clause.kind === 'else') {
      context.restore(normal);
      context.statement(clause.body);
      normal = context.snapshot();
    } else {
      finalBody = clause.body;
    }
  }

  const states = [normal, ...handlers];

  if (finalBody === undefined) {
    context.join(states);
  } else {
    context.restore(before);
    forgetLoopWrites(body, context);
    // Unhandled exceptions also execute finally, even with except clauses.
    states.push({ ...context.snapshot(), flow: Flow.raise });
    context.join(inspectFinally(finalBody, states, context));
  }
};

export { inspectPythonTry };
