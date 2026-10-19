import type { SyntaxNode } from '@lezer/common';

import { iterate, type ControlContext } from './control';
import { data, requireData } from './data';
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

  return {
    clause: {
      kind: 'for',
      targets: parts.slice(index + 1, end).filter((target) => target.name !== ','),
      input,
    },
    next: end + 2,
  };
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
    !names.has(context.text(left))
  ) {
    return null;
  }

  const allowed = context.evaluate(right);

  if (
    allowed.kind === 'list' &&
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

  const run = (index: number, names: ReadonlySet<string>): void => {
    const clause = clauses[index];

    if (clause === undefined) {
      for (const node of head) {
        requireData([context.evaluate(node)]);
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
          run(index + 1, bound);
        },
        scope,
      );

      return;
    }

    requireData([context.evaluate(clause.condition)]);
    const narrowed = allowedLiterals(clause.condition, names, context);

    if (narrowed === null) {
      run(index + 1, names);

      return;
    }

    const previous = context.bindings.get(narrowed.name) ?? unknown;

    for (const value of narrowed.values) {
      context.bindings.set(narrowed.name, value);
      run(index + 1, names);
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

  return data;
};

export { inspectComprehension };
