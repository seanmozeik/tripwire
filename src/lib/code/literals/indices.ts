import { data, requireData } from '../data';
import type { Value } from '../types';

const LIMIT = 128;

const sizeOf = (value: Value, python: boolean): Value => {
  requireData([value]);

  if (value.kind === 'list' && value.opaque !== true && value.unordered !== true) {
    return { kind: 'number', value: value.items.length };
  }

  if (value.kind === 'string') {
    // Python counts Unicode code points, JavaScript counts UTF-16 units.
    const length = python ? Array.from(value.value).length : value.value.length;

    return { kind: 'number', value: length };
  }

  return data;
};

// Keep bulk computations as data. Only small, exactly representable ranges
// can establish which names a loop will pass to a filesystem operation.
const pythonRange = (args: readonly Value[]): Value | null => {
  if (args.length < 1 || args.length > 3 || !args.every((item) => item.kind === 'number')) {
    return null;
  }

  const [first, second, third] = args;

  if (first === undefined) {
    return null;
  }

  const start = second === undefined ? 0 : first.value;
  const end = second?.value ?? first.value;
  const step = third?.value ?? 1;

  if (step === 0) {
    return data;
  }

  const items: Value[] = [];

  for (let n = start; step > 0 ? n < end : n > end; n += step) {
    if (items.length >= LIMIT || !Number.isSafeInteger(n)) {
      return data;
    }

    items.push({ kind: 'number', value: n });
  }

  return { kind: 'list', items };
};

const fromArrayLike = (value: Value | undefined): Extract<Value, { kind: 'list' }> | null => {
  if (value?.kind === 'builtin' && value.collection !== undefined) {
    return value.collection.opaque === true ? null : value.collection;
  }

  if (value?.kind === 'list' && value.opaque !== true) {
    return value;
  }

  if (value?.kind !== 'object' || value.opaque === true || value.entries.size !== 1) {
    return null;
  }

  const length = value.entries.get('length');

  if (
    length?.kind !== 'number' ||
    !Number.isSafeInteger(length.value) ||
    length.value < 0 ||
    length.value > LIMIT
  ) {
    return null;
  }

  return { kind: 'list', items: Array.from({ length: length.value }, () => data) };
};

const integerExpression = (a: number, operator: string, b: number): Value | null => {
  switch (operator) {
    case '<': {
      return { kind: 'boolean', value: a < b };
    }

    case '>': {
      return { kind: 'boolean', value: a > b };
    }

    case '<=': {
      return { kind: 'boolean', value: a <= b };
    }

    case '>=': {
      return { kind: 'boolean', value: a >= b };
    }

    case '==':
    case '===': {
      return { kind: 'boolean', value: a === b };
    }

    case '!=':
    case '!==': {
      return { kind: 'boolean', value: a !== b };
    }

    default: {
      break;
    }
  }

  if (!['+', '-', '*'].includes(operator)) {
    return null;
  }

  let value = a * b;

  if (operator === '+') {
    value = a + b;
  } else if (operator === '-') {
    value = a - b;
  }

  return Number.isSafeInteger(value) ? { kind: 'number', value } : data;
};

const scalarTruth = (item: Value): boolean | undefined => {
  if (item.kind === 'boolean' || item.kind === 'number' || item.kind === 'string') {
    return Boolean(item.value);
  }

  return undefined;
};

const shortCircuit = (left: Value, operator: string, right: Value): Value | null => {
  if (!['&&', '||', '??', 'and', 'or'].includes(operator)) {
    return null;
  }

  const truth = scalarTruth(left);

  if (truth === undefined) {
    return null;
  }

  requireData([right]);

  if (operator === '??') {
    return left;
  }

  return truth === (operator === 'and' || operator === '&&') ? right : left;
};

export { fromArrayLike, integerExpression, pythonRange, scalarTruth, shortCircuit, sizeOf };
