import type { SyntaxNode } from '@lezer/common';

import { data, requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';

interface AssignmentContext {
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly bind: (name: string, value: Value) => void;
  readonly mutate: (target: SyntaxNode, value: Value) => void;
}

const chainedAssignment = (parts: readonly SyntaxNode[], context: AssignmentContext): boolean => {
  const assignments = parts.filter((part) => part.name === 'AssignOp');

  if (assignments.length > 1) {
    const expression = parts.at(-1);

    if (expression === undefined || assignments.some((part) => context.text(part) !== '=')) {
      return failInspection('Unsupported chained assignment.');
    }

    const value = context.evaluate(expression);
    let start = 0;

    for (const [index] of parts.entries().filter(([, part]) => part.name === 'AssignOp')) {
      const targets = parts.slice(start, index).filter((target) => target.name !== ',');

      if (targets.length === 1 && targets[0]?.name === 'MemberExpression') {
        context.mutate(targets[0], value);
      } else if (targets.length === 1 && targets[0]?.name === 'VariableName') {
        context.bind(context.text(targets[0]), value);
      } else {
        return failInspection('Unsupported chained assignment target.');
      }

      start = index + 1;
    }

    return true;
  }

  return false;
};

const inspectPythonAssignment = (
  parts: readonly SyntaxNode[],
  context: AssignmentContext,
): boolean => {
  if (chainedAssignment(parts, context)) {
    return true;
  }

  if (parts.some((part) => part.name === ',')) {
    const at = parts.findIndex((part) => part.name === 'AssignOp');
    const targets = parts.slice(0, at).filter((part) => part.name !== ',');
    const expressions = parts.slice(at + 1).filter((part) => part.name !== ',');

    if (at === -1 || targets.some((part) => part.name !== 'VariableName')) {
      return failInspection('Unsupported tuple assignment.');
    }

    const values = expressions.map((part) => context.evaluate(part));
    const [first] = values;
    let items: readonly Value[] = values;

    if (values.length === 1) {
      if (first?.kind === 'list' && first.opaque !== true) {
        ({ items } = first);
      } else {
        requireData(values);
        items = targets.map(() => data);
      }
    }

    for (const [index, target] of targets.entries()) {
      context.bind(context.text(target), items[index] ?? data);
    }

    return true;
  }

  return false;
};

export { inspectPythonAssignment };
