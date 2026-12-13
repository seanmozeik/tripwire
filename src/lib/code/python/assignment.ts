import type { SyntaxNode } from '@lezer/common';

import { sequenceValue } from '../containers';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { bindPythonTargets } from './unpack';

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

  const at = parts.findIndex((part) => part.name === 'AssignOp');
  const targets = parts.slice(0, at);
  const expressions = parts.slice(at + 1);

  if (
    at === -1 ||
    (!parts.some((part) => part.name === ',') &&
      !['TupleExpression', 'ParenthesizedExpression', 'ArrayExpression'].includes(
        targets[0]?.name ?? '',
      ))
  ) {
    return false;
  }

  const [first] = expressions;

  if (first === undefined) {
    return failInspection('Missing unpacking source.');
  }

  const value =
    expressions.length === 1
      ? context.evaluate(first)
      : sequenceValue(expressions, context.evaluate);

  bindPythonTargets(targets, value, (target, item) => {
    context.bind(context.text(target), item);
  });

  return true;
};

export { inspectPythonAssignment };
