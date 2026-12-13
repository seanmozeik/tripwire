import type { SyntaxNode } from '@lezer/common';

import type { ControlContext } from '../control';
import { literalNumber } from '../literals/scalar';
import { children, failInspection } from '../syntax';

const directStep = (node: SyntaxNode, name: string, context: ControlContext): number | null => {
  const parts = children(node);
  const [first, second] = parts;

  if (first === undefined || second === undefined) {
    return null;
  }

  if (
    parts.length === 2 &&
    (node.name === 'UnaryExpression' || node.name === 'PostfixExpression')
  ) {
    const [operand, op] = node.name === 'UnaryExpression' ? [second, first] : [first, second];

    if (operand.name === 'VariableName' && context.text(operand) === name) {
      const update = context.text(op);

      if (update === '++') {
        return 1;
      }

      if (update === '--') {
        return -1;
      }
    }
  }

  return assignmentStep(node, name, context);
};

const assignmentStep = (node: SyntaxNode, name: string, context: ControlContext): number | null => {
  const [target, op, right, ...extra] = children(node);

  if (
    node.name !== 'AssignmentExpression' ||
    target?.name !== 'VariableName' ||
    context.text(target) !== name ||
    op === undefined ||
    right === undefined ||
    extra.length > 0
  ) {
    return null;
  }

  const operator = context.text(op);

  if (operator !== '=' || right.name !== 'BinaryExpression') {
    return signedStep(operator, right, context);
  }

  const [counter, arithmetic, step, ...other] = children(right);

  if (
    counter?.name !== 'VariableName' ||
    context.text(counter) !== name ||
    arithmetic === undefined ||
    step === undefined ||
    other.length > 0
  ) {
    return null;
  }

  return signedStep(`${context.text(arithmetic)}=`, step, context);
};

const signedStep = (
  operator: string,
  literal: SyntaxNode,
  context: ControlContext,
): number | null => {
  if (literal.name !== 'Number' || (operator !== '+=' && operator !== '-=')) {
    return null;
  }

  const delta = literalNumber(context.text(literal));

  if (delta.kind !== 'number' || delta.value <= 0) {
    return null;
  }

  return operator === '+=' ? delta.value : -delta.value;
};

// The induction variable is rebound for the body. A test that depends on it on
// both sides has no fixed bound, even when both operands start out equal.
const simpleBound = (node: SyntaxNode, name: string, context: ControlContext): boolean => {
  if (node.name === 'Number') {
    return true;
  }

  if (node.name === 'VariableName') {
    return context.text(node) !== name;
  }

  const [obj, op, value, ...other] = children(node);

  if (obj === undefined || op === undefined || value === undefined || other.length > 0) {
    return false;
  }

  if (node.name === 'ParenthesizedExpression') {
    return obj.name === '(' && value.name === ')' && simpleBound(op, name, context);
  }

  if (node.name === 'BinaryExpression') {
    return (
      ['+', '-'].includes(context.text(op)) &&
      value.name === 'Number' &&
      simpleBound(obj, name, context)
    );
  }

  return (
    node.name === 'MemberExpression' &&
    obj.name === 'VariableName' &&
    context.text(obj) !== name &&
    op.name === '.' &&
    value.name === 'PropertyName'
  );
};

const count = (start: number, op: string, end: number, step: number): number => {
  const distance = end - start;

  if (!Number.isSafeInteger(distance)) {
    return 0;
  }

  if (op === '!=' || op === '!==') {
    return distance % step === 0 ? distance / step : 0;
  }

  if ((step > 0 && (op === '<' || op === '<=')) || (step < 0 && (op === '>' || op === '>='))) {
    return op.endsWith('=') ? Math.floor(distance / step) + 1 : Math.ceil(distance / step);
  }

  return 0;
};

const hasExit = (node: SyntaxNode): boolean => {
  if (['ArrowFunction', 'FunctionExpression', 'FunctionDeclaration'].includes(node.name)) {
    return false;
  }

  return (
    ['BreakStatement', 'ContinueStatement', 'ReturnStatement', 'ThrowStatement'].includes(
      node.name,
    ) || children(node).some((part) => hasExit(part))
  );
};

interface LoopSpec {
  readonly name: string;
  readonly left: SyntaxNode;
  readonly bound: SyntaxNode;
  readonly operator: SyntaxNode;
  readonly update: SyntaxNode;
}

const loopSpec = (
  init: SyntaxNode | undefined,
  tests: readonly SyntaxNode[],
  updates: readonly SyntaxNode[],
  context: ControlContext,
): LoopSpec | null => {
  const [test] = tests;
  const [update] = updates;

  if (
    init?.name !== 'VariableDeclaration' ||
    init.firstChild?.name !== 'let' ||
    test?.name !== 'BinaryExpression' ||
    tests.length !== 1 ||
    updates.length !== 1 ||
    update === undefined
  ) {
    return null;
  }

  const variable = init.getChild('VariableDefinition');
  const [left, operator, bound, ...other] = children(test);

  if (
    variable === null ||
    left?.name !== 'VariableName' ||
    operator?.name !== 'CompareOp' ||
    bound === undefined ||
    other.length > 0 ||
    !simpleBound(bound, context.text(variable), context)
  ) {
    return null;
  }

  return { name: context.text(variable), left, bound, operator, update };
};

// Restrict exact iteration to lexical counters with a pure, stable bound.
// Unknown tests and updates use the general loop inspector, which visits
// the entire test, body and update with loop-carried values forgotten.
const inspectCountedLoop = (
  init: SyntaxNode | undefined,
  tests: readonly SyntaxNode[],
  updates: readonly SyntaxNode[],
  body: SyntaxNode,
  context: ControlContext,
): boolean => {
  const spec = loopSpec(init, tests, updates, context);

  if (spec === null) {
    return false;
  }

  const { name, left, bound, operator, update } = spec;
  const start = context.bindings.own(name);
  const step = directStep(update, name, context);

  if (context.text(left) !== name || start?.kind !== 'number' || step === null || hasExit(body)) {
    return false;
  }

  const end = context.evaluate(bound);

  if (end.kind !== 'number') {
    return false;
  }

  const iterations = count(start.value, context.text(operator), end.value, step);

  if (iterations <= 0 || iterations > 128) {
    return false;
  }

  if (!Number.isSafeInteger(start.value + iterations * step)) {
    return failInspection('Loop update exceeds the exact integer range.');
  }

  for (let n = 0; n < iterations; n += 1) {
    const index = start.value + n * step;

    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(n * step)) {
      return failInspection('Loop counter exceeds the exact integer range.');
    }

    context.indexedBody(name, index, body);
    const next = context.evaluate(bound);

    if (next.kind !== 'number' || next.value !== end.value) {
      return failInspection('Loop bound changed during iteration.');
    }
  }

  return true;
};

export { inspectCountedLoop };
