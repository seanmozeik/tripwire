import type { CallArguments } from '../arguments';
import { data, requireData } from '../data';
import { joinValues } from '../evaluation/choices';
import { opaqueView, possibleItem } from '../evaluation/references';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { invalidateContainer } from '../values';
import { selected } from './iterables';

const dictionaryAdditions = (input: CallArguments): readonly Value[] => {
  const items = [...input.keywords.values()];
  requireData([...input.positional, ...items]);

  for (const source of input.positional) {
    // Dict accepts both a mapping and a sequence of key/value pairs.
    const field = possibleItem(source);
    items.push(field, possibleItem(field));
  }

  return items;
};

const fromKeys = (input: CallArguments): Value => {
  const [source, common = data] = input.positional;
  const entries = new Map<string, Value>();

  if (input.positional.length < 1 || input.positional.length > 2 || input.keywords.size !== 0) {
    return failInspection('fromkeys needs one sequence and an optional value.');
  }

  if (
    source?.kind === 'list' &&
    source.opaque !== true &&
    source.unordered !== true &&
    source.items.length <= 128 &&
    source.items.every((item) => item.kind === 'string')
  ) {
    for (const key of source.items) {
      entries.set(key.value, common);
    }
  } else {
    const result: Value = { kind: 'object', entries };
    invalidateContainer(result, [common]);

    return result;
  }

  return { kind: 'object', entries };
};

const dictionaryCall = (name: string, input: CallArguments): Value => {
  const [source] = input.positional;
  const entries = new Map<string, Value>();

  requireData([...input.positional, ...input.keywords.values()]);

  if (name === 'dict.fromkeys') {
    return fromKeys(input);
  } else if (input.positional.length > 1) {
    return failInspection('The dictionary constructor takes at most one positional argument.');
  } else if (source !== undefined && (source.kind !== 'object' || source.opaque === true)) {
    const result: Value = { kind: 'object', entries };
    invalidateContainer(result, dictionaryAdditions(input));

    return result;
  }

  for (const [key, item] of source?.entries ?? []) {
    entries.set(key, item);
  }

  for (const [key, item] of input.keywords) {
    entries.set(key, item);
  }

  return { kind: 'object', entries };
};

// Each next() can observe a different element. An iterator alias can
// advance the same cursor, and the fallback can win after exhaustion.
const nextValue = (args: readonly Value[]): Value => {
  requireData(args);
  const [input, fallback] = args;

  if (input === undefined || args.length > 2) {
    return failInspection('next needs an iterator and an optional default.');
  }

  if (input.kind === 'list' && input.opaque !== true && input.items.length <= 128) {
    const choices = fallback === undefined ? input.items : [...input.items, fallback];

    return choices.length === 0 ? data : joinValues(choices);
  }

  return possibleItem(input, args.slice(1));
};

const selectedElement = (name: string, input: CallArguments): Value => {
  const { positional: args, keywords } = input;
  const [source] = args;
  const fallback = keywords.get('default');
  const defaults = fallback === undefined ? [] : [fallback];

  requireData([...args, ...defaults]);

  if (source === undefined) {
    return data;
  }

  if (name === 'sorted') {
    return source.kind === 'list' && source.opaque !== true
      ? { kind: 'list', items: [...source.items], unordered: true }
      : opaqueView(source);
  }

  return args.length === 1 ? selected(source, defaults) : joinValues([...args, ...defaults]);
};

export { dictionaryAdditions, dictionaryCall, nextValue, selectedElement };
