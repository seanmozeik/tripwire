import type { SyntaxNode } from '@lezer/common';

import { callArguments, type CallArguments } from './arguments';
import { iterate, type ControlContext } from './control';
import { requireData } from './data';
import { generatorResult } from './python/results';
import { children, failInspection } from './syntax';
import type { Value } from './types';
import { unknown } from './values';

type Clause =
  | { readonly kind: 'for'; readonly targets: readonly SyntaxNode[]; readonly input: SyntaxNode }
  | { readonly kind: 'if'; readonly condition: SyntaxNode };

const MAX_GENERATORS = 4;
const MAX_ALLOWED_VALUES = 128;

const forClause = (
  parts: readonly SyntaxNode[],
  index: number,
): { readonly clause: Clause; readonly next: number } => {
  const end = parts.findIndex((candidate, position) => position > index && candidate.name === 'in');
  const input = parts[end + 1];

  if (end === -1 || input === undefined) {
    return failInspection('Unsupported comprehension.');
  }

  // ParseCode permits a recovery node only around a verified tuple star.
  const targets = parts
    .slice(index + 1, end)
    .map((part) => (part.type.isError ? (part.firstChild ?? part) : part));

  return { clause: { kind: 'for', targets, input }, next: end + 2 };
};

const clausesOf = (parts: readonly SyntaxNode[], first: number): readonly Clause[] => {
  const clauses: Clause[] = [];
  let index = first;

  while (index < parts.length) {
    const name = parts[index]?.name;
    const condition = parts[index + 1];

    if (name === 'for') {
      const parsed = forClause(parts, index);
      clauses.push(parsed.clause);
      index = parsed.next;
    } else if (name === 'if' && condition !== undefined) {
      clauses.push({ kind: 'if', condition });
      index += 2;
    } else {
      return failInspection('Unsupported comprehension clause.');
    }
  }

  return clauses;
};

// A filter such as "x in ('a', 'b')" narrows x to the listed literals, so the
// remaining clauses and the result expression see each real value.
const allowedLiterals = (
  condition: SyntaxNode,
  names: ReadonlySet<string>,
  context: ControlContext,
): { readonly name: string; readonly values: readonly Value[] } | null => {
  const [left, operator, right] = children(condition);

  if (
    condition.name !== 'BinaryExpression' ||
    left?.name !== 'VariableName' ||
    operator === undefined ||
    context.text(operator) !== 'in' ||
    right === undefined ||
    !names.has(context.text(left)) ||
    !['TupleExpression', 'ArrayExpression', 'SetExpression', 'VariableName'].includes(right.name) ||
    (right.name !== 'VariableName' &&
      children(right).some(
        (field) => !['(', ')', '[', ']', '{', '}', ',', 'String'].includes(field.name),
      ))
  ) {
    return null;
  }

  const allowed = context.evaluate(right);

  if (
    allowed.kind === 'list' &&
    allowed.opaque !== true &&
    allowed.items.length > 0 &&
    allowed.items.length <= MAX_ALLOWED_VALUES &&
    allowed.items.every((value) => value.kind === 'string')
  ) {
    return { name: context.text(left), values: allowed.items };
  }

  return null;
};

const targetNames = (node: SyntaxNode, context: ControlContext, names: Set<string>): void => {
  if (node.name === 'VariableName' || node.name === 'VariableDefinition') {
    names.add(context.text(node));
  }

  for (const part of children(node)) {
    targetNames(part, context, names);
  }
};

// Inspects list, set, dictionary, and generator comprehensions with any number of
// "for" and "if" clauses. Each generator uses the same bounded iteration and
// loop-carried invalidation as a "for" statement, and every evaluated expression
// counts against the shared step budget.
const inspectComprehension = (parts: readonly SyntaxNode[], context: ControlContext): Value => {
  const first = parts.findIndex((part) => part.name === 'for');
  const head = parts.slice(0, first).filter((part) => part.name !== ':');

  if (first < 1 || head.length === 0) {
    return failInspection('Unsupported comprehension.');
  }

  const clauses = clausesOf(parts, first);

  if (clauses.filter((clause) => clause.kind === 'for').length > MAX_GENERATORS) {
    return failInspection('Comprehension nesting exceeds the inspected generator limit.');
  }

  const scope = parts[0]?.parent ?? undefined;

  // Loop variables are local to the comprehension. Put back what this scope held for
  // those names, but keep every other binding that the inspected calls changed.
  const loopNames = new Set<string>();

  for (const clause of clauses) {
    if (clause.kind === 'for') {
      for (const target of clause.targets) {
        targetNames(target, context, loopNames);
      }
    }
  }

  const saved = new Map<string, Value | undefined>(
    [...loopNames].map((name) => [name, context.bindings.own(name)]),
  );

  const candidates: Value[] = [];
  const dictionary = scope?.name === 'DictionaryComprehensionExpression';

  const run = (index: number, names: ReadonlySet<string>, eligible = true): void => {
    const clause = clauses[index];

    if (clause === undefined) {
      for (const node of head) {
        const value = context.evaluate(node);
        requireData([value]);

        if (eligible && node === head.at(-1)) {
          candidates.push(value);
        }
      }

      return;
    }

    if (clause.kind === 'for') {
      const bound = new Set(names);

      for (const target of clause.targets) {
        if (target.name === 'VariableName') {
          bound.add(context.text(target));
        }
      }

      iterate(
        clause.targets,
        clause.input,
        context,
        () => {
          run(index + 1, bound, eligible);
        },
        scope,
      );

      return;
    }

    const predicate = context.evaluate(clause.condition);
    requireData([predicate]);
    // Always inspect the body. Omit a candidate from the returned list only
    // when its own filter is known false for this concrete iteration.
    const keep = eligible && (predicate.kind !== 'boolean' || predicate.value);
    const narrowed = allowedLiterals(clause.condition, names, context);

    if (narrowed === null) {
      run(index + 1, names, keep);

      return;
    }

    const previous = context.bindings.get(narrowed.name) ?? unknown;

    for (const value of narrowed.values) {
      context.bindings.set(narrowed.name, value);
      run(index + 1, names, keep);
    }

    context.bindings.set(narrowed.name, previous);
  };

  run(0, new Set());

  for (const [name, value] of saved) {
    if (value === undefined) {
      context.bindings.delete(name);
    } else {
      context.bindings.set(name, value);
    }
  }

  // Filters and unknown iteration counts make indices unreliable. A later
  // loop can still check every candidate without choosing an order.
  return generatorResult(candidates, dictionary);
};

const EAGER = new Set([
  'all',
  'any',
  'sum',
  'min',
  'max',
  'sorted',
  'list',
  'tuple',
  'set',
  'frozenset',
  'dict',
  'next',
  'collections.Counter',
  'statistics.mean',
  'statistics.fmean',
  'statistics.median',
]);

const consumesNow = (fn: Value): boolean => {
  if (fn.kind === 'symbol') {
    return EAGER.has(fn.name);
  }

  if (fn.kind !== 'method') {
    return false;
  }

  const { receiver, name } = fn;

  if (
    name === 'join' ||
    (name === 'update' && receiver.kind === 'data' && receiver.containers === undefined)
  ) {
    return true;
  }

  // A built-in collection consumes its input during the call, even if
  // earlier writes have already made its individual entries uncertain.
  return (
    (receiver.kind === 'list' ||
      receiver.kind === 'object' ||
      (receiver.kind === 'data' && receiver.containers !== undefined)) &&
    [
      'update',
      'extend',
      'extendleft',
      'intersection',
      'difference',
      'union',
      'symmetric_difference',
    ].includes(name)
  );
};

// A generator constructed directly in a known consumer cannot outlive
// that call. A later argument with effects could still change its inputs
// before consumption, so only literal defaults get this treatment.
const comprehensionArguments = (
  fn: Value,
  parts: readonly SyntaxNode[],
  context: ControlContext,
  source: string,
  inspect: (visit: () => Value, target?: Value) => Value,
): CallArguments => {
  const eager = consumesNow(fn);

  const consume = (fields: readonly SyntaxNode[]): Value => {
    const visit = () => inspectComprehension(fields, context);

    if (!eager) {
      return inspect(visit);
    }

    return fn.kind === 'method' && ['update', 'extend', 'extendleft'].includes(fn.name)
      ? inspect(visit, fn.receiver)
      : visit();
  };

  if (parts.some((part) => part.name === 'for')) {
    return { positional: [consume(parts)], keywords: new Map<string, Value>() };
  }

  const [first, key, op, value] = parts;

  const immediate =
    eager &&
    first?.name === 'ComprehensionExpression' &&
    (parts.length === 1 ||
      (parts.length === 4 &&
        key !== undefined &&
        context.text(key) === 'default' &&
        op?.name === 'AssignOp' &&
        value !== undefined &&
        ['Number', 'String', 'Boolean', 'None'].includes(value.name)));

  return callArguments(
    parts,
    (part) =>
      immediate && part === first ? consume(children(part).slice(1, -1)) : context.evaluate(part),
    source,
    fn,
  );
};

export { inspectComprehension, comprehensionArguments };
