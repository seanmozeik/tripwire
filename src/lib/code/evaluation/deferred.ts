import type { SyntaxNode } from '@lezer/common';

import { data, isData } from '../data';
import type { ScopeSnapshot } from '../scope';
import { children } from '../syntax';
import type { Value } from '../types';
import { unknown } from '../values';
import { containersOf } from './references';

interface Changes {
  readonly names: ReadonlySet<string>;
  readonly containers: boolean;
}

const MUTATORS = new Set([
  'push',
  'pop',
  'shift',
  'unshift',
  'splice',
  'sort',
  'reverse',
  'copyWithin',
  'fill',
  'set',
  'add',
  'delete',
  'clear',
  'assign',
]);

// A queued callback can observe any later assignment, including writes made by
// another callback. Scan once per program and forget just the unstable captures.
const deferredChanges = (
  root: SyntaxNode,
  source: string,
  onContainerWrite?: (node: SyntaxNode) => void,
): Changes => {
  const names = new Set<string>();
  let containers = false;
  const text = (part: SyntaxNode) => source.slice(part.from, part.to);

  const mark = (part: SyntaxNode): void => {
    if (part.name === 'MemberExpression') {
      onContainerWrite?.(part);
      containers = true;
    } else if (part.name === 'VariableName' || part.name === 'VariableDefinition') {
      names.add(text(part));
    } else {
      for (const child of children(part)) {
        mark(child);
      }
    }
  };

  const visit = (node: SyntaxNode): void => {
    if (node.name === 'AssignmentExpression' || node.name === 'UpdateExpression') {
      const target = node.firstChild;

      if (target !== null) {
        mark(target);
      }
    } else if (node.name === 'PostfixExpression' || node.name === 'UnaryExpression') {
      if (children(node).some((part) => ['++', '--', 'delete'].includes(text(part)))) {
        mark(node);
      }
    } else if (node.name === 'VariableDeclaration' && node.firstChild?.name === 'var') {
      for (const child of children(node)) {
        if (['VariableDefinition', 'ArrayPattern', 'ObjectPattern'].includes(child.name)) {
          mark(child);
        }
      }
    } else if (node.name === 'PropertyName' && MUTATORS.has(text(node))) {
      onContainerWrite?.(node);
      containers = true;
    }

    for (let child = node.firstChild; child !== null; child = child.nextSibling) {
      visit(child);
    }
  };

  visit(root);

  return { names, containers };
};

// A capture can be too late to rely on its contents. A write through
// that same capture must still invalidate any aliases owned by the caller.
const unstableCapture = (value: Value): Value => {
  if (!isData(value)) {
    return unknown;
  }

  const containers = containersOf(value);

  return containers.length === 0 ? data : { kind: 'data', containers, incomplete: true };
};

const stableValue = (value: Value, changes: Changes): Value => {
  if (!changes.containers) {
    return value;
  }

  if (
    (value.kind === 'data' && value.containers !== undefined) ||
    (value.kind === 'builtin' && value.collection !== undefined) ||
    value.kind === 'list' ||
    value.kind === 'object' ||
    value.kind === 'instance' ||
    value.kind === 'method' ||
    value.kind === 'bound-method'
  ) {
    return unstableCapture(value);
  }

  if (value.kind === 'promise') {
    return { ...value, result: stableValue(value.result, changes) };
  }

  return value;
};

const forgetCaptures = (snapshot: ScopeSnapshot, changes: Changes): void => {
  for (const [scope, values] of snapshot) {
    for (const [name, value] of values) {
      if (changes.names.has(name)) {
        scope.set(name, unstableCapture(value));
      } else if (changes.containers) {
        scope.set(name, stableValue(value, changes));
      }
    }
  }
};

export { deferredChanges, forgetCaptures, stableValue };

export type { Changes };
