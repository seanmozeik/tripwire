import { data, requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { guardIteration, invalidateContainer, revision } from '../values';
import { opaqueView, possibleItem } from './references';

type List = Extract<Value, { kind: 'list' }>;

type Indexed = Extract<Value, { kind: 'builtin' }> & { readonly collection: List };

type Key = string | number | boolean;

type Invoke = (fn: Value, args: readonly Value[], repeated?: boolean) => Value;

const keyed = (value: Value): value is Indexed =>
  value.kind === 'builtin' && value.collection !== undefined;

const keyOf = (value: Value | undefined): Key | undefined =>
  value?.kind === 'number' || value?.kind === 'string' || value?.kind === 'boolean'
    ? value.value
    : undefined;

const list = (items: readonly Value[]): List => ({ kind: 'list', items });

const opaqueCollection = (items: readonly Value[]): List => {
  const result = list([]);
  invalidateContainer(result, items);

  return result;
};

const knownItems = (item: Value): readonly Value[] | undefined =>
  item.kind === 'list' && item.opaque !== true && item.unordered !== true ? item.items : undefined;

// Snapshot pairs, keeping references to their contents. A later assignment
// to the original pair cannot change a Map entry, but a nested write can.
const rows = (input: Value | undefined, pairs: boolean, propertyNames = false): List => {
  if (input === undefined) {
    return list([]);
  }

  const source = keyed(input) ? input.collection : input;

  if (
    source.kind !== 'list' ||
    source.opaque === true ||
    source.unordered === true ||
    source.items.length > 128
  ) {
    return opaqueCollection([possibleItem(source)]);
  }

  const seen = new Map<Key, Value>();

  for (const item of source.items) {
    const entry = knownItems(item);

    const name = pairs ? entry?.[0] : item;
    const key = keyOf(name);

    if (key === undefined || name === undefined) {
      return opaqueCollection(source.items);
    }

    if (propertyNames && ['__proto__', 'constructor', 'prototype'].includes(String(key))) {
      return failInspection('Prototype keys are not inspected.');
    }

    seen.set(propertyNames ? String(key) : key, pairs ? list([name, entry?.[1] ?? data]) : item);
  }

  return list([...seen.values()]);
};

const objectFrom = (input: Value | undefined): Value => {
  const entries = new Map<string, Value>();
  const table = rows(input, true, true);
  const result: Value = { kind: 'object', entries };

  if (table.opaque === true) {
    invalidateContainer(result, [possibleItem(possibleItem(table))]);

    return result;
  }

  for (const row of table.items) {
    if (row.kind === 'list') {
      entries.set(String(keyOf(row.items[0])), row.items[1] ?? data);
    }
  }

  return result;
};

const keyedCall = (name: string, args: readonly Value[]): Value | null => {
  if (!['Map', 'Set', 'Object.fromEntries', 'Array', 'Array.of'].includes(name)) {
    return null;
  }

  requireData(args);

  if (name === 'Object.fromEntries') {
    return objectFrom(args[0]);
  }

  if (name === 'Array.of' || name === 'Array') {
    const [first] = args;

    if (
      name === 'Array' &&
      args.length === 1 &&
      first !== undefined &&
      !['string', 'string-set', 'object', 'list', 'boolean', 'text', 'promise'].includes(first.kind)
    ) {
      // One number creates holes. An unknown argument could be that length.
      return opaqueView(data, args);
    }

    return list([...args]);
  }

  return { kind: 'builtin', name, collection: rows(args[0], name === 'Map') };
};

const pairOf = (receiver: Indexed, entry: Value): readonly [Value, Value] => {
  if (receiver.name === 'Set') {
    return [entry, entry];
  }

  if (entry.kind === 'list' && entry.opaque !== true && entry.unordered !== true) {
    return [entry.items[0] ?? data, entry.items[1] ?? data];
  }

  const item = possibleItem(entry);

  return [item, item];
};

const lookup = (receiver: Indexed, key: Value | undefined): Value => {
  const { collection } = receiver;
  const selected = keyOf(key);

  if (selected === undefined || collection.opaque === true) {
    return possibleItem(possibleItem(collection));
  }

  for (const entry of collection.items) {
    const [k, v] = pairOf(receiver, entry);

    if (keyOf(k) === undefined) {
      return possibleItem(possibleItem(collection));
    }

    if (keyOf(k) === selected) {
      return v;
    }
  }

  return data;
};

const iterator = (receiver: Indexed, name: string): Value => {
  const { collection } = receiver;
  guardIteration(collection);

  const project = (entry: Value): Value => {
    const [key, value] = pairOf(receiver, entry);

    if (name === 'entries') {
      return list([key, value]);
    }

    return name === 'keys' ? key : value;
  };

  if (collection.opaque === true) {
    return opaqueView(data, [project(possibleItem(collection))]);
  }

  return { kind: 'list', items: collection.items.map(project), unordered: true };
};

const eachEntry = (receiver: Indexed, args: readonly Value[], invoke: Invoke): Value => {
  const [callback, ...rest] = args;
  requireData(rest);

  if (callback === undefined) {
    return failInspection('Missing collection callback.');
  }

  const { collection } = receiver;
  const uncertain = collection.opaque === true || collection.items.length === 0;
  const items = uncertain ? [possibleItem(collection)] : collection.items;
  const start = revision(collection);

  for (const item of items) {
    const [key, value] = pairOf(receiver, item);
    requireData([invoke(callback, [value, key, receiver], uncertain)]);

    if (revision(collection) !== start) {
      return failInspection('Mutation changes the bounds of collection iteration.');
    }
  }

  return data;
};

const keyedMethod = (
  fn: Extract<Value, { kind: 'method' }>,
  args: readonly Value[],
  invoke: Invoke,
): Value | null => {
  const { receiver, name } = fn;

  if (!keyed(receiver)) {
    return null;
  }

  if (name === 'forEach') {
    return eachEntry(receiver, args, invoke);
  }

  requireData(args);

  if (name === 'get' && receiver.name === 'Map') {
    return lookup(receiver, args[0]);
  }

  if (['keys', 'values', 'entries'].includes(name)) {
    return iterator(receiver, name);
  }

  if (name === 'has') {
    return data;
  }

  if (name === 'delete' || name === 'clear') {
    invalidateContainer(receiver.collection);

    return data;
  }

  if ((receiver.name === 'Map' && name === 'set') || (receiver.name === 'Set' && name === 'add')) {
    invalidateContainer(
      receiver.collection,
      receiver.name === 'Map' ? [list([args[0] ?? data, args[1] ?? data])] : args,
    );

    return receiver;
  }

  return failInspection('Unsupported keyed collection method.');
};

const groupBy = (args: readonly Value[], invoke: Invoke): Value => {
  const [items, callback] = args;

  if (args.length !== 2 || items === undefined || callback === undefined) {
    return failInspection('Grouping requires inspected data and a callback.');
  }

  requireData([items]);
  const input = keyed(items) ? items.collection : items;
  const before = revision(input);

  const exact =
    input.kind === 'list' &&
    input.opaque !== true &&
    input.unordered !== true &&
    input.items.length > 0 &&
    input.items.length <= 128;

  const values = exact ? input.items : [possibleItem(input)];
  const groups = new Map<Key, { key: Value; members: Value[] }>();
  const missing: Value[] = [];

  for (const [position, value] of values.entries()) {
    const key = invoke(
      callback,
      [value, exact ? { kind: 'number', value: position } : data],
      !exact,
    );

    requireData([key]);

    if (revision(input) !== before) {
      return failInspection('Mutation changes grouping inputs.');
    }

    const k = keyOf(key);

    if (!exact || k === undefined) {
      missing.push(key);
    } else {
      const group = groups.get(k) ?? { key, members: [] };
      group.members.push(value);
      groups.set(k, group);
    }
  }

  if (missing.length > 0) {
    const row = list([possibleItem(list(missing)), opaqueView(input)]);

    return { kind: 'builtin', name: 'Map', collection: opaqueCollection([row]) };
  }

  return {
    kind: 'builtin',
    name: 'Map',
    collection: list([...groups.values()].map(({ key, members }) => list([key, list(members)]))),
  };
};

export { keyedCall, keyedMethod, groupBy };
