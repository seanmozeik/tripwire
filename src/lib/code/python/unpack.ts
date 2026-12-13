import type { SyntaxNode } from '@lezer/common';

import { data, requireData } from '../data';
import { joinValues } from '../evaluation/choices';
import { opaqueView, possibleItem } from '../evaluation/references';
import { children, failInspection } from '../syntax';
import type { Value } from '../types';

type Bind = (target: SyntaxNode, value: Value) => void;

const unpackItem = (
  items: readonly Value[],
  index: number,
  length: number,
  star: number,
): Value => {
  if (star < 0 || index < star) {
    return items[index] ?? data;
  }

  if (index === star) {
    return { kind: 'list', items: items.slice(index, items.length - (length - index - 1)) };
  }

  return items[items.length - length + index] ?? data;
};

// A starred binding collects the middle items. Trailing targets are indexed
// from the end and retain the same aliases as the original sequence.
const unpackSequence = (fields: readonly SyntaxNode[], value: Value, bind: Bind): void => {
  const parts = fields.filter((part) => part.name !== ',');
  const star = parts.findIndex((part) => part.name === '*');
  const targets = parts.filter((part) => part.name !== '*');

  if (targets.length === 0 || parts.length - targets.length > 1 || star >= targets.length) {
    return failInspection('Unsupported unpacking target.');
  }

  const items =
    value.kind === 'list' && value.opaque !== true && value.unordered !== true ? value.items : null;

  if (items === null) {
    requireData([value]);

    const candidate =
      value.kind === 'list' && value.opaque !== true && value.items.length <= 128
        ? joinValues(value.items)
        : possibleItem(value);

    for (const [index, target] of targets.entries()) {
      bindPythonTargets([target], index === star ? opaqueView(value) : candidate, bind);
    }

    return;
  }

  for (const [index, target] of targets.entries()) {
    bindPythonTargets([target], unpackItem(items, index, targets.length, star), bind);
  }
};

const bindPythonTargets = (targets: readonly SyntaxNode[], value: Value, bind: Bind): void => {
  const [only] = targets;

  if (targets.length !== 1 || only === undefined) {
    unpackSequence(targets, value, bind);
  } else if (only.name === 'VariableName') {
    bind(only, value);
  } else if (only.name === 'ParenthesizedExpression') {
    bindPythonTargets(children(only).slice(1, -1), value, bind);
  } else if (only.name === 'TupleExpression' || only.name === 'ArrayExpression') {
    unpackSequence(children(only).slice(1, -1), value, bind);
  } else {
    return failInspection('Unsupported unpacking target.');
  }
};

export { bindPythonTargets };
