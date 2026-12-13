import type { SyntaxNode } from '@lezer/common';

import { data, requireData, text as unknownText } from '../data';
import type { Scope } from '../scope';
import { failInspection } from '../syntax';
import type { Value } from '../types';

interface UnaryContext {
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly mutate: (operand: SyntaxNode) => void;
  readonly bindings: Scope;
}

const literalUnary = (value: Value, operator: string): Value | null => {
  if (value.kind === 'boolean' && ['not', '!'].includes(operator)) {
    return { kind: 'boolean', value: !value.value };
  }

  return value.kind === 'number' && operator === '-'
    ? { kind: 'number', value: -value.value }
    : null;
};

const unaryExpression = (
  node: SyntaxNode,
  parts: readonly SyntaxNode[],
  context: UnaryContext,
): Value => {
  const operator = parts.find((part) =>
    ['typeof', 'ArithOp', 'LogicOp', 'BitOp', 'UpdateOp', 'not', 'void', 'delete'].includes(
      part.name,
    ),
  );

  const operand = parts.find((part) => part !== operator);

  if (operand === undefined) {
    return failInspection('Missing unary operand.');
  }

  if (node.name === 'PostfixExpression' && operator?.name === 'LogicOp') {
    return context.evaluate(operand);
  }

  if (operator?.name === 'typeof') {
    if (
      operand.name !== 'VariableName' ||
      context.bindings.get(context.text(operand)) !== undefined
    ) {
      context.evaluate(operand);
    }

    return unknownText;
  }

  if (
    operator !== undefined &&
    ['++', '--', 'delete'].includes(context.text(operator)) &&
    operand.name === 'MemberExpression'
  ) {
    context.mutate(operand);

    return data;
  }

  const value = context.evaluate(operand);
  requireData([value]);

  const literal = literalUnary(value, operator === undefined ? '' : context.text(operator));

  if (literal !== null) {
    return literal;
  }

  if (operator !== undefined && ['++', '--'].includes(context.text(operator))) {
    if (operand.name !== 'VariableName') {
      return failInspection('Computed update target.');
    }

    context.bindings.assign(context.text(operand), data);
  }

  return data;
};

export { unaryExpression };
