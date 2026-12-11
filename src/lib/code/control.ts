import type { SyntaxNode } from '@lezer/common';

import { data, isData, requireData } from './data';
import { dictionaryItems } from './python/dictionary';
import type { Scope, Scopes, ScopeSnapshot } from './scope';
import { children, failInspection } from './syntax';
import type { Value } from './types';
import { textValue, unknown } from './values';

const Flow = { normal: 1, continue: 2, break: 4, return: 8, raise: 16 } as const;

const STATEMENT_FLOW: Readonly<Record<string, number>> = {
  BreakStatement: Flow.break,
  ContinueStatement: Flow.continue,
};

interface EvaluationSnapshot {
  readonly scopes: ScopeSnapshot;
  readonly cwd: string | null;
  readonly flow: number;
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

const joinEvaluationStates = (
  states: readonly EvaluationSnapshot[],
  scopes: Scopes,
  accepted: number = Flow.normal,
): { readonly cwd: string | null; readonly flow: number } => {
  const normal = states.filter((state) => (state.flow & accepted) > 0);
  const reaching = normal.length > 0 ? normal : states;
  scopes.join(reaching.map((state) => state.scopes));

  const cwd = reaching.every((state) => state.cwd === reaching[0]?.cwd)
    ? (reaching[0]?.cwd ?? null)
    : null;

  let flow = 0;

  for (const flag of Object.values(Flow)) {
    if (states.some((state) => (state.flow & flag) > 0)) {
      flow += flag;
    }
  }

  return { cwd, flow };
};

const inspectBranches = (node: SyntaxNode, context: ControlContext): void => {
  let before = context.snapshot();
  const states: EvaluationSnapshot[] = [];
  let hasElse = false;

  for (const part of children(node)) {
    if (part.name === 'else') {
      hasElse = true;
    } else if (!['if', 'elif', '(', ')'].includes(part.name)) {
      context.restore(before);

      if (part.name === 'Body' || part.name === 'Block' || part.name.endsWith('Statement')) {
        context.statement(part);
        states.push(context.snapshot());
      } else {
        requireData([context.evaluate(part)]);
        before = context.snapshot();
      }
    }
  }

  if (!hasElse) {
    states.push(before);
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

const containsLoopJump = (node: SyntaxNode): boolean =>
  ['ContinueStatement', 'BreakStatement'].includes(node.name) ||
  children(node).some((part) => containsLoopJump(part));

const iterationValues = (iterable: Value): readonly Value[] => {
  if (iterable.kind === 'dictionary-view') {
    const resolved = dictionaryItems(iterable);

    return resolved.kind === 'list'
      ? resolved.items
      : failInspection('Unresolved dictionary view.');
  }

  if (iterable.kind === 'list' && iterable.opaque !== true) {
    return iterable.items;
  }

  if (iterable.kind === 'object' && iterable.opaque !== true) {
    return [...iterable.entries.keys()].map((key) => textValue(key));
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

  const container = iterable.kind === 'dictionary-view' ? iterable.receiver : iterable;

  const repeated =
    !['list', 'object', 'dictionary-view'].includes(iterable.kind) ||
    ((iterable.kind === 'list' || iterable.kind === 'object') && iterable.opaque === true) ||
    (iterable.kind === 'list' && iterable.unordered === true) ||
    (body !== undefined && containsLoopJump(body));

  // Empty bodies are also checked; unreachable syntax cannot hide operations.
  for (const value of values.length === 0 ? [unknown] : values) {
    context.restore({ ...context.snapshot(), flow: Flow.normal });
    bindTargets(targets, value, context);

    if (repeated) {
      context.repeat(body ?? input, visit);
    } else {
      visit();
    }

    if ((container.kind === 'list' || container.kind === 'object') && container.opaque === true) {
      failInspection('Mutation of an iterated container changes the iteration bounds.');
    }

    const state = context.snapshot();
    states.push({
      ...state,
      flow:
        (state.flow & ~(Flow.continue | Flow.break)) |
        ((state.flow & (Flow.continue | Flow.break)) > 0 ? Flow.normal : 0),
    });
  }

  context.join(states);
};

const splitForClauses = (parts: readonly SyntaxNode[]): SyntaxNode[][] => {
  const clauses: SyntaxNode[][] = [[]];

  for (const part of parts) {
    if (part.name === ';') {
      clauses.push([]);
    } else {
      clauses.at(-1)?.push(part);
    }
  }

  return clauses;
};

const evaluateDataNodes = (nodes: readonly SyntaxNode[], context: ControlContext): void => {
  for (const part of nodes) {
    requireData([context.evaluate(part)]);
  }
};

const inspectForSpec = (
  node: SyntaxNode,
  forSpec: SyntaxNode,
  block: SyntaxNode | undefined,
  context: ControlContext,
): void => {
  if (block === undefined) {
    return failInspection('Unsupported JavaScript loop form.');
  }

  const inner = children(forSpec).filter((part) => part.name !== '(' && part.name !== ')');
  const [first, ...rest] = inner;

  const initStatement =
    first !== undefined &&
    (first.name === 'VariableDeclaration' || first.name === 'ExpressionStatement')
      ? first
      : undefined;

  const clauses = splitForClauses(initStatement === undefined ? inner : rest);
  const expectedClauses = initStatement === undefined ? 3 : 2;

  if (clauses.length !== expectedClauses) {
    return failInspection('Unsupported JavaScript loop form.');
  }

  if (initStatement === undefined) {
    evaluateDataNodes(clauses[0] ?? [], context);
  } else {
    context.statement(initStatement);
  }

  const testClause = initStatement === undefined ? (clauses[1] ?? []) : (clauses[0] ?? []);
  const updateClause = initStatement === undefined ? (clauses[2] ?? []) : (clauses[1] ?? []);

  if (testClause.length === 0) {
    return failInspection('Unbounded JavaScript loop.');
  }

  context.repeat(node, () => {
    evaluateDataNodes(testClause, context);
    context.statement(block);
    evaluateDataNodes(updateClause, context);
  });
};

const inspectLoop = (node: SyntaxNode, context: ControlContext): void => {
  const parts = children(node);
  const forSpec = parts.find((part) => part.name === 'ForSpec');

  if (forSpec !== undefined) {
    inspectForSpec(node, forSpec, parts.at(2), context);

    return;
  }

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

export {
  STATEMENT_FLOW,
  joinEvaluationStates,
  Flow,
  forgetLoopWrites,
  inspectBranches,
  inspectLoop,
  iterate,
};

export type { ControlContext, EvaluationSnapshot };
