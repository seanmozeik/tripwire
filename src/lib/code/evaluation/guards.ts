import type { SyntaxNode } from '@lezer/common';

import type { ControlContext } from '../control';
import { literalValue } from '../python/literals';
import { children } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { boundedStrings } from './choices';
import { javascriptMembership, subject, type Guard } from './membership';

const literalItems = (
  node: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): readonly string[] | null => {
  const elements =
    node.name === 'String'
      ? [node]
      : children(node).filter((item) => !['(', ')', '[', ']', '{', '}', ','].includes(item.name));

  if (
    elements.length === 0 ||
    elements.length > 16 ||
    !elements.every((item) => item.name === 'String')
  ) {
    return null;
  }

  const values = elements.map((item) => literalValue(context.text(item), language));

  return values.every((item) => item.kind === 'string') ? values.map((item) => item.value) : null;
};

const combine = (a: Guard | null, b: Guard | null, positive: boolean): Guard | null => {
  if (
    a === null ||
    b === null ||
    a.positive !== positive ||
    b.positive !== positive ||
    a.name !== b.name ||
    a.values.length + b.values.length > 16
  ) {
    return null;
  }

  return { name: a.name, positive, values: [...a.values, ...b.values] };
};

const membership = (
  parts: readonly SyntaxNode[],
  context: ControlContext,
  language: CodeLanguage,
): Guard | null => {
  const [left, op] = parts;
  const right = parts.at(-1);

  if (
    language !== 'python' ||
    left?.name !== 'VariableName' ||
    op === undefined ||
    right === undefined ||
    !['ArrayExpression', 'TupleExpression', 'SetExpression'].includes(right.name)
  ) {
    return null;
  }

  const positive = op.name === 'in' && parts.length === 3;

  if (!positive && !(op.name === 'not' && parts[2]?.name === 'in' && parts.length === 4)) {
    return null;
  }

  const values = literalItems(right, context, language);

  return values === null ? null : { name: context.text(left), positive, values };
};

// Only matching edges of explicit comparisons refine a variable. General
// truthiness, coercive equality, object properties and computed sets do not.
const literalGuard = (
  node: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): Guard | null => {
  if (node.name === 'CallExpression' && language !== 'python') {
    return javascriptMembership(node, context, language);
  }

  const parts = children(node);
  const [left, op] = parts;

  if (
    node.name === 'UnaryExpression' &&
    parts.length === 2 &&
    left !== undefined &&
    op !== undefined &&
    context.text(left) === '!'
  ) {
    const inner = literalGuard(op, context, language);

    return inner === null ? null : { ...inner, positive: !inner.positive };
  }

  if (node.name === 'ParenthesizedExpression' && op !== undefined && parts.length === 3) {
    return literalGuard(op, context, language);
  }

  return node.name === 'BinaryExpression' ? binaryGuard(parts, context, language) : null;
};

const binaryGuard = (
  parts: readonly SyntaxNode[],
  context: ControlContext,
  language: CodeLanguage,
): Guard | null => {
  const [left, op, right] = parts;

  if (left === undefined || op === undefined || right === undefined) {
    return null;
  }

  const operator = context.text(op);

  if (['or', '||', 'and', '&&'].includes(operator)) {
    return combine(
      literalGuard(left, context, language),
      literalGuard(right, context, language),
      operator === 'or' || operator === '||',
    );
  }

  if (
    parts.length !== 3 ||
    !(language === 'python' ? ['==', '!='] : ['===', '!==']).includes(operator)
  ) {
    return membership(parts, context, language);
  }

  const [variable, literal] = left.name === 'String' ? [right, left] : [left, right];

  const name = subject(variable, context, language);

  if (name === null || literal.name !== 'String') {
    return null;
  }

  const values = literalItems(literal, context, language);

  return values === null ? null : { name, positive: operator.startsWith('='), values };
};

const refineBranch = (
  part: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): { yes: ReturnType<ControlContext['snapshot']>; no: ReturnType<ControlContext['snapshot']> } => {
  const unchanged = context.snapshot();
  const guard = literalGuard(part, context, language);
  const original: Value | undefined = guard === null ? undefined : context.bindings.get(guard.name);

  if (
    guard === null ||
    original === undefined ||
    !['string', 'string-set', 'text', 'data'].includes(original.kind)
  ) {
    return { yes: unchanged, no: unchanged };
  }

  context.bindings.assign(guard.name, boundedStrings(guard.values));
  const narrowed = context.snapshot();

  return guard.positive ? { yes: narrowed, no: unchanged } : { yes: unchanged, no: narrowed };
};

export { refineBranch };
