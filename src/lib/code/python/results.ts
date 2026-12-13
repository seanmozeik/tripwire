import type { SyntaxNode } from '@lezer/common';

import { sequenceValue } from '../containers';
import { data, requireData } from '../data';
import { opaqueView, possibleItem } from '../evaluation/references';
import type { Value } from '../types';
import { invalidateContainer } from '../values';

type Evaluate = (node: SyntaxNode) => Value;

// A comma after return or yield builds a tuple even without parentheses.
// Inspect every member in evaluation order, including starred expansions.
const expressionResult = (parts: readonly SyntaxNode[], evaluate: Evaluate): Value => {
  const [first] = parts;

  if (parts.some((part) => part.name === ',')) {
    return sequenceValue(parts, evaluate);
  }

  return first === undefined ? data : evaluate(first);
};

const appendYield = (target: Value[], parts: readonly SyntaxNode[], evaluate: Evaluate): void => {
  const delegate = parts[1]?.name === 'from';
  const value = expressionResult(parts.slice(delegate ? 2 : 1), evaluate);
  requireData([value]);

  if (!delegate) {
    target.push(value);
  } else if (
    value.kind === 'list' &&
    value.opaque !== true &&
    target.length + value.items.length <= 128
  ) {
    target.push(...value.items);
  } else {
    target.push(possibleItem(value));
  }
};

// Unknown order or a shared iterator cursor can remove candidates, never
// add any. Keep aliases even when there are too many positions to enumerate.
const generatorResult = (items: readonly Value[], dictionary = false): Value => {
  if (dictionary) {
    const mapping: Value = { kind: 'object', entries: new Map() };
    invalidateContainer(mapping, items);

    return mapping;
  }

  return items.length > 0 && items.length <= 128
    ? { kind: 'list', items, unordered: true }
    : opaqueView(data, items);
};

const functionResult = (returned: Value, yields: readonly Value[] | undefined): Value =>
  yields === undefined ? returned : generatorResult(yields);

export { expressionResult, generatorResult, appendYield, functionResult };
