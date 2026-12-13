import type { SyntaxNode } from '@lezer/common';

import { joinedDirectories, type WorkingDirectory } from '../working-directories';
import { data, isData, requireData } from './data';
import { inspectCountedLoop } from './evaluation/counted-loops';
import { refineBranch } from './evaluation/guards';
import { containersOf, joinedData, possibleItem } from './evaluation/references';
import { dictionaryItems } from './python/dictionary';
import { bindPythonTargets } from './python/unpack';
import type { Scope, Scopes, ScopeSnapshot } from './scope';
import { children, failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { revision, textValue, unknown } from './values';

const Flow = { normal: 1, continue: 2, break: 4, return: 8, raise: 16 } as const;

const STATEMENT_FLOW: Readonly<Record<string, number>> = {
  BreakStatement: Flow.break,
  ContinueStatement: Flow.continue,
};

interface EvaluationSnapshot {
  readonly scopes: ScopeSnapshot;
  readonly cwd: WorkingDirectory;
  readonly flow: number;
}

interface ControlContext {
  readonly bindings: Scope;
  readonly destructure: (node: SyntaxNode, value: Value) => void;
  readonly indexedBody: (name: string, index: number, body: SyntaxNode) => void;
  readonly beginIteration: () => void;
  readonly repeat: (body: SyntaxNode, visit: () => void) => void;
  readonly exceptional: (visit: () => void) => EvaluationSnapshot;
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
): { readonly cwd: WorkingDirectory; readonly flow: number } => {
  const normal = states.filter((state) => (state.flow & accepted) > 0);
  const reaching = normal.length > 0 ? normal : states;
  scopes.join(reaching.map((state) => state.scopes));

  const cwd = joinedDirectories(reaching.map((state) => state.cwd));

  let flow = 0;

  for (const flag of Object.values(Flow)) {
    if (states.some((state) => (state.flow & flag) > 0)) {
      flow += flag;
    }
  }

  return { cwd, flow };
};

const inspectBranches = (
  node: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): void => {
  let before = context.snapshot();
  let taken = before;
  const states: EvaluationSnapshot[] = [];
  let hasElse = false;

  for (const part of children(node)) {
    if (part.name === 'else') {
      hasElse = true;
      taken = before;
    } else if (!['if', 'elif', '(', ')'].includes(part.name)) {
      if (part.name === 'Body' || part.name === 'Block' || part.name.endsWith('Statement')) {
        context.restore(taken);
        context.statement(part);
        states.push(context.snapshot());
      } else {
        context.restore(before);
        const predicate = context.evaluate(part);

        if (predicate.kind !== 'closure' && predicate.kind !== 'closure-set') {
          requireData([predicate]);
        }

        const edges = refineBranch(part, context, language);
        before = edges.no;
        taken = edges.yes;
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
          previous !== undefined && isData(previous) ? joinedData([data, previous]) : unknown,
        );
      }
    }
  }

  if (node.name === 'CallExpression' || node.name === 'MemberExpression') {
    for (const part of parts) {
      if (part.name === 'VariableName') {
        const value = context.bindings.get(context.text(part)) ?? unknown;

        // Forgetting a position is an analysis step. Only a real write
        // should change a revision or trip a lazy input guard.
        for (const container of containersOf(value)) {
          container.opaque = true;
        }
      }
    }
  }

  for (const part of parts) {
    forgetLoopWrites(part, context);
  }
};

const bindTargets = (
  targets: readonly SyntaxNode[],
  value: Value,
  context: ControlContext,
): void => {
  const [only] = targets;

  if (
    targets.length === 1 &&
    only !== undefined &&
    ['VariableDefinition', 'ArrayPattern', 'ObjectPattern'].includes(only.name)
  ) {
    context.destructure(only, value);

    return;
  }

  bindPythonTargets(targets, value, (target, item) => {
    context.bindings.set(context.text(target), item);
  });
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
    [
      'data',
      'text',
      'string',
      'string-set',
      'counter',
      'list',
      'object',
      'file',
      'file-set',
      'builtin',
    ].includes(iterable.kind) ||
    (iterable.kind === 'symbol' && iterable.name === 'sys.stdin')
  ) {
    return [possibleItem(iterable)];
  }

  return failInspection('Iteration needs bounded literals or inert JSON data.');
};

const iterationKeys = (value: Value): readonly Value[] => {
  requireData([value]);

  if (value.kind === 'object' && value.opaque !== true) {
    return Object.keys(Object.fromEntries(value.entries)).map((key) => textValue(key));
  }

  if (value.kind === 'list' && value.opaque !== true && value.unordered !== true) {
    return value.items.map((_, index) => textValue(String(index)));
  }

  return [data];
};

const mayRepeat = (iterable: Value, body: SyntaxNode | undefined): boolean =>
  !['list', 'object', 'dictionary-view'].includes(iterable.kind) ||
  (iterable.kind === 'dictionary-view' &&
    (iterable.receiver.kind === 'data' || iterable.receiver.opaque === true)) ||
  ((iterable.kind === 'list' || iterable.kind === 'object') && iterable.opaque === true) ||
  (iterable.kind === 'list' && iterable.unordered === true) ||
  (body !== undefined && containsLoopJump(body));

const iterate = (
  targets: readonly SyntaxNode[],
  input: SyntaxNode | undefined,
  context: ControlContext,
  visit: () => void,
  body?: SyntaxNode,
  keys = false,
): void => {
  if (input === undefined) {
    return failInspection('Only simple iteration bindings are inspected.');
  }

  const source = context.evaluate(input);
  const iterable = !keys && source.kind === 'builtin' ? (source.collection ?? source) : source;
  const values = keys ? iterationKeys(iterable) : iterationValues(iterable);

  if (values.length > 128) {
    return failInspection('Iteration needs bounded literals or inert JSON data.');
  }

  const before = context.snapshot();
  const states: EvaluationSnapshot[] = [before];

  const container = iterable.kind === 'dictionary-view' ? iterable.receiver : iterable;

  const initial = revision(container);
  const repeated = mayRepeat(iterable, body);

  // Empty bodies are also checked; unreachable syntax cannot hide operations.
  for (const value of values.length === 0 ? [unknown] : values) {
    context.beginIteration();
    bindTargets(targets, value, context);

    if (repeated) {
      context.repeat(body ?? input, visit);
    } else {
      visit();
    }

    if (revision(container) !== initial) {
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

  if (inspectCountedLoop(initStatement, testClause, updateClause, block, context)) {
    return;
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

  const spec = parts.find((part) => part.name === 'ForOfSpec' || part.name === 'ForInSpec');

  if (spec !== undefined) {
    const fields = children(spec);
    const [, declaration, target, operator, input] = fields;
    const block = parts.at(-1);

    if (
      fields.length !== 6 ||
      !['const', 'let'].includes(declaration?.name ?? '') ||
      (operator?.name !== 'of' && operator?.name !== 'in') ||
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
      operator.name === 'in',
    );

    return;
  }

  const index = parts.findIndex((part) => part.name === 'in');
  const body = parts[index + 2];

  if (index < 2 || body?.name !== 'Body') {
    return failInspection('Unsupported loop shape.');
  }

  iterate(
    parts.slice(1, index),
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
