import type { CallArguments } from '../arguments';
import { requireData } from '../data';
import { binaryValue } from '../evaluation/expressions';
import { indexedValue, namedMember } from '../members';
import { failInspection } from '../syntax';
import type { Value } from '../types';

type Accessor = Extract<Value, { kind: 'python-accessor' }>;

type Resolve = (target: Value, args: CallArguments) => Value;

const attributes = (value: Value, name: Value, multiple: boolean): Value => {
  if (name.kind !== 'string') {
    return failInspection('Attribute selection needs a literal name.');
  }

  const parts = multiple ? name.value.split('.') : [name.value];

  if (parts.length > 16 || !parts.every((part) => /^[a-zA-Z][a-zA-Z0-9_]*$/u.test(part))) {
    return failInspection('Dynamic or private attributes are not inspected.');
  }

  let result = value;

  for (const part of parts) {
    result = namedMember(result, part, 'python');
  }

  return result;
};

const applyAccessor = (accessor: Accessor, input: CallArguments, resolve: Resolve): Value => {
  const [receiver] = input.positional;

  if (receiver === undefined || input.positional.length !== 1 || input.keywords.size > 0) {
    return failInspection('An operator accessor takes one inspected receiver.');
  }

  requireData([receiver]);

  const [first, ...rest] = accessor.arguments;

  if (first === undefined) {
    return failInspection('Missing operator selector.');
  }

  if (accessor.operation === 'operator.methodcaller') {
    const method = attributes(receiver, first, false);

    if (method.kind !== 'method') {
      return failInspection('The selected method is not inspected.');
    }

    return resolve(method, { positional: rest, keywords: accessor.keywords });
  }

  const values = accessor.arguments.map((key) =>
    accessor.operation === 'operator.itemgetter'
      ? indexedValue(receiver, key, 'python')
      : attributes(receiver, key, true),
  );

  if (values.length === 1 && values[0] !== undefined) {
    return values[0];
  }

  requireData(values);

  return { kind: 'list', items: values };
};

const operatorCall = (fn: Value, input: CallArguments, resolve: Resolve): Value | null => {
  if (fn.kind === 'python-accessor') {
    return applyAccessor(fn, input, resolve);
  }

  if (fn.kind !== 'symbol' || !fn.name.startsWith('operator.')) {
    return null;
  }

  const { name } = fn;
  const args = input.positional;

  if (['operator.itemgetter', 'operator.attrgetter', 'operator.methodcaller'].includes(name)) {
    requireData([...args, ...input.keywords.values()]);

    if (args.length === 0 || (name !== 'operator.methodcaller' && input.keywords.size > 0)) {
      return failInspection('Unexpected operator arguments.');
    }

    return { kind: 'python-accessor', operation: name, arguments: args, keywords: input.keywords };
  }

  const [a, b] = args;

  if (a === undefined || b === undefined || args.length !== 2 || input.keywords.size !== 0) {
    return null;
  }

  switch (name) {
    case 'operator.getitem': {
      return indexedValue(a, b, 'python');
    }

    case 'operator.add':
    case 'operator.concat': {
      return binaryValue(a, '+', b, 'python');
    }

    case 'operator.mul': {
      return binaryValue(a, '*', b, 'python');
    }

    case 'operator.or_': {
      return binaryValue(a, '|', b, 'python');
    }

    default: {
      return null;
    }
  }
};

export { operatorCall };
