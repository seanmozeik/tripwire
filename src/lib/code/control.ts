import type { SyntaxNode } from '@lezer/common';

import { data, isData, requireData } from './data';
import type { Scope, ScopeSnapshot } from './scope';
import { children, failInspection } from './syntax';
import type { Value } from './types';
import { unknown } from './values';

interface EvaluationSnapshot {
  readonly scopes: ScopeSnapshot;
  readonly cwd: string | null;
}

interface ControlContext {
  readonly bindings: Scope;
  readonly repeat: (body: SyntaxNode, visit: () => void) => void;
  readonly snapshot: () => EvaluationSnapshot;
  readonly restore: (snapshot: EvaluationSnapshot) => void;
  readonly join: (states: readonly EvaluationSnapshot[]) => void;
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly statement: (node: SyntaxNode) => void;
}

const inspectBranches = (node: SyntaxNode, context: ControlContext): void => {
  let before = context.snapshot();
  const states: EvaluationSnapshot[] = [before];

  for (const part of children(node).filter(
    (child) => !['if', 'elif', 'else', '(', ')'].includes(child.name),
  )) {
    context.restore(before);

    if (part.name === 'Body' || part.name === 'Block' || part.name.endsWith('Statement')) {
      context.statement(part);
      states.push(context.snapshot());
    } else {
      requireData([context.evaluate(part)]);
      before = context.snapshot();
      states.push(before);
    }
  }

  context.join(states);
};

// For unknown iteration counts, forget every binding written in the body before
// checking it. This prevents an alias changed late in one iteration being used
// as its old safe value in a later iteration.
const forgetLoopWrites = (node: SyntaxNode, context: ControlContext): void => {
  const parts = children(node);

  if (
    [
      'AssignStatement',
      'ImportStatement',
      'ForStatement',
      'VariableDeclaration',
      'WithStatement',
      'UpdateStatement',
      'AssignmentExpression',
      'NamedExpression',
      'UpdateExpression',
    ].includes(node.name)
  ) {
    const end = parts.findIndex((part) => ['AssignOp', 'Equals', 'in'].includes(part.name));

    for (const part of end === -1 ? parts : parts.slice(0, end)) {
      if (part.name === 'VariableName' || part.name === 'VariableDefinition') {
        const previous = context.bindings.get(context.text(part));
        context.bindings.assign(
          context.text(part),
          previous !== undefined && isData(previous) ? data : unknown,
        );
      }
    }
  }

  if (node.name === 'CallExpression' || node.name === 'MemberExpression') {
    for (const part of parts) {
      if (part.name === 'VariableName') {
        const value = context.bindings.get(context.text(part));

        if (value?.kind === 'list' || value?.kind === 'object') {
          value.opaque = true;
        }
      }
    }
  }

  for (const part of parts) {
    forgetLoopWrites(part, context);
  }
};

const bindTarget = (target: SyntaxNode, value: Value, context: ControlContext): void => {
  if (target.name === 'ArrayPattern') {
    if (
      children(target).some((part) => !['[', ']', ',', 'VariableDefinition'].includes(part.name))
    ) {
      return failInspection('Destructuring defaults or nested patterns are not inspected.');
    }

    const names = children(target).filter((part) => part.name === 'VariableDefinition');

    for (const [index, name] of names.entries()) {
      context.bindings.set(
        context.text(name),
        value.kind === 'list' ? (value.items[index] ?? data) : data,
      );
    }
  } else {
    context.bindings.set(context.text(target), value);
  }
};

const TUPLE_TARGETS = new Set(['TupleExpression', 'ParenthesizedExpression', 'ArrayExpression']);

const checkTargets = (targets: readonly SyntaxNode[]): void => {
  if (targets.length === 0) {
    return failInspection('Only simple iteration bindings are inspected.');
  }

  for (const target of targets) {
    if (TUPLE_TARGETS.has(target.name)) {
      checkTargets(
        children(target).filter((part) => !['(', ')', '[', ']', ','].includes(part.name)),
      );
    } else if (!['VariableName', 'VariableDefinition', 'ArrayPattern'].includes(target.name)) {
      return failInspection('Only simple iteration bindings are inspected.');
    }
  }
};

// Python allows several comma-separated targets and nested tuple targets, such as
// "for i, (a, b) in ...". Each position reads the matching literal item, else inert data.
const bindTargets = (
  targets: readonly SyntaxNode[],
  value: Value,
  context: ControlContext,
): void => {
  const [only] = targets;

  if (targets.length === 1 && only !== undefined && !TUPLE_TARGETS.has(only.name)) {
    bindTarget(only, value, context);

    return;
  }

  const items =
    targets.length === 1 && only !== undefined
      ? children(only).filter((part) => !['(', ')', '[', ']', ','].includes(part.name))
      : targets;

  for (const [index, target] of items.entries()) {
    bindTargets(
      [target],
      value.kind === 'list' && value.opaque !== true ? (value.items[index] ?? data) : data,
      context,
    );
  }
};

const containerMutated = (value: Extract<Value, { kind: 'list' }>): boolean =>
  value.opaque === true;

const containsLoopJump = (node: SyntaxNode): boolean =>
  ['ContinueStatement', 'BreakStatement'].includes(node.name) ||
  children(node).some((part) => containsLoopJump(part));

const iterationValues = (iterable: Value): readonly Value[] => {
  if (iterable.kind === 'list' && iterable.opaque !== true) {
    return iterable.items;
  }

  if (iterable.kind === 'sequence') {
    requireData([iterable.item]);

    return [iterable.item];
  }

  if (iterable.kind === 'builtin' && iterable.name === 'xml-element') {
    return [iterable];
  }

  if (
    ['data', 'text', 'string', 'list', 'object', 'file', 'builtin'].includes(iterable.kind) ||
    (iterable.kind === 'symbol' && iterable.name === 'sys.stdin')
  ) {
    return [data];
  }

  return failInspection('Iteration needs bounded literals or inert JSON data.');
};

const iterate = (
  targets: readonly SyntaxNode[],
  input: SyntaxNode | undefined,
  context: ControlContext,
  visit: () => void,
  body?: SyntaxNode,
): void => {
  checkTargets(targets);

  if (input === undefined) {
    return failInspection('Only simple iteration bindings are inspected.');
  }

  const iterable = context.evaluate(input);
  const values = iterationValues(iterable);

  if (values.length > 128) {
    return failInspection('Iteration needs bounded literals or inert JSON data.');
  }

  const before = context.snapshot();
  const states: EvaluationSnapshot[] = [before];

  const repeated =
    iterable.kind !== 'list' ||
    iterable.opaque === true ||
    (body !== undefined && containsLoopJump(body));

  // Empty bodies are also checked; unreachable syntax cannot hide operations.
  for (const value of values.length === 0 ? [unknown] : values) {
    bindTargets(targets, value, context);

    if (iterable.kind === 'list' && !repeated) {
      visit();

      if (containerMutated(iterable)) {
        failInspection('Mutation of an iterated container changes the iteration bounds.');
      }
    } else {
      context.repeat(body ?? input, visit);
    }

    states.push(context.snapshot());
  }

  context.join(states);
};

const inspectLoop = (node: SyntaxNode, context: ControlContext): void => {
  const parts = children(node);
  const spec = parts.find((part) => part.name === 'ForOfSpec');

  if (spec !== undefined) {
    const fields = children(spec);
    const [, declaration, target, operator, input] = fields;
    const block = parts.at(2);

    if (
      fields.length !== 6 ||
      !['const', 'let'].includes(declaration?.name ?? '') ||
      operator?.name !== 'of' ||
      block === undefined
    ) {
      return failInspection('Unsupported JavaScript iteration form.');
    }

    iterate(
      target === undefined ? [] : [target],
      input,
      context,
      () => {
        context.statement(block);
      },
      block,
    );

    return;
  }

  const index = parts.findIndex((part) => part.name === 'in');
  const body = parts[index + 2];

  if (index < 2 || body?.name !== 'Body') {
    return failInspection('Unsupported loop shape.');
  }

  iterate(
    parts.slice(1, index).filter((part) => part.name !== ','),
    parts[index + 1],
    context,
    () => {
      context.statement(body);
    },
    body,
  );
};

export { forgetLoopWrites, inspectBranches, inspectLoop, iterate };

export type { ControlContext, EvaluationSnapshot };
