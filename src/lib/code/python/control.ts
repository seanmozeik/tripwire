import type { SyntaxNode } from '@lezer/common';

import { isBuiltinException } from '../builtins';
import type { ControlContext } from '../control';
import { data, requireData } from '../data';
import { inspectTryPaths } from '../evaluation/exceptions';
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

  const branches = clauses(parts.slice(parts.indexOf(body) + 1));

  const handlers = branches
    .filter((branch) => branch.kind === 'except')
    .map((clause) => () => {
      inspectHandler(clause, context, bind);
    });

  inspectTryPaths(
    {
      body,
      handlers,
      otherwise: branches.find((clause) => clause.kind === 'else')?.body,
      cleanup: branches.find((clause) => clause.kind === 'finally')?.body,
    },
    context,
  );
};

export { inspectPythonTry };
