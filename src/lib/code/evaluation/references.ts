import { failInspection } from '../syntax';
import type { Value } from '../types';

type Container = Extract<Value, { kind: 'object' | 'list' }>;

const inert: Value = { kind: 'data' };

// Writes can invalidate positions without severing references to nested
// objects. Record only new references. The original items stay on the node.
const additions = new WeakMap<Container, Set<Container>>();

const containersOf = (value: Value): readonly Container[] => {
  if (value.kind === 'list' || value.kind === 'object') {
    return [value];
  }

  if (value.kind === 'dictionary-view') {
    return containersOf(value.receiver);
  }

  if (value.kind === 'builtin' && value.collection !== undefined) {
    return [value.collection];
  }

  if (value.kind === 'promise') {
    const result = containersOf(value.result);

    return value.rejection === undefined ? result : [...result, ...containersOf(value.rejection)];
  }

  return value.kind === 'data' ? (value.containers ?? []) : [];
};

const collect = (references: Set<Container>, values: Iterable<Value>): boolean => {
  let incomplete = false;

  for (const value of values) {
    const containers = containersOf(value);
    incomplete ||=
      containers.length === 0 ||
      value.kind === 'promise' ||
      value.kind === 'builtin' ||
      value.kind === 'dictionary-view' ||
      (value.kind === 'data' && value.incomplete === true);

    for (const container of containers) {
      references.add(container);

      if (references.size > 128) {
        failInspection('Too many possible container references.');
      }
    }
  }

  return incomplete;
};

const rememberInsertions = (target: Container, items: readonly Value[]): void => {
  if (items.some((item) => containersOf(item).length > 0)) {
    const references = additions.get(target) ?? new Set<Container>();
    collect(references, items);
    additions.set(target, references);
  }
};

// Keep complete alternatives together. Splitting each property into its own
// set would lose the association between a command and its working directory.
const joinedData = (values: readonly Value[]): Value => {
  const choices = new Set<Container>();
  const incomplete = collect(choices, values);

  return choices.size === 0
    ? inert
    : { kind: 'data', containers: [...choices], ...(incomplete && { incomplete: true }) };
};

// Indexing, callbacks and removals can return a mutable item. An absent key
// or unknown index cannot prove a target, even when only one item is known.
const possibleItem = (source: Value, defaults: readonly Value[] = []): Value => {
  if (source.kind === 'dictionary-view') {
    const field = source.mode === 'keys' ? inert : possibleItem(source.receiver);
    const result: Value = source.mode === 'items' ? { kind: 'list', items: [inert, field] } : field;

    return joinedData([inert, result, ...defaults]);
  }

  const choices = new Set<Container>();
  collect(choices, defaults);
  let entries = 0;

  for (const container of containersOf(source)) {
    const extra = additions.get(container);
    entries +=
      (container.kind === 'list' ? container.items.length : container.entries.size) +
      (extra?.size ?? 0);

    if (entries > 12_000) {
      return failInspection('Container selection exceeds the value inspection budget.');
    }

    collect(choices, container.kind === 'list' ? container.items : container.entries.values());

    if (extra !== undefined) {
      collect(choices, extra);
    }
  }

  return choices.size === 0 ? inert : { kind: 'data', containers: [...choices], incomplete: true };
};

// A shallow copy with unknown shape can still share mutable elements.
const opaqueView = (source: Value, also: readonly Value[] = []): Value => {
  const item = possibleItem(source, also);

  return item.kind === 'data' && item.containers !== undefined
    ? { kind: 'list', items: [item], opaque: true }
    : inert;
};

// A cycle has a finite footprint. Cap the total number of identities and
// visited entries before a large graph can crowd out a later alias.
const reachable = (values: readonly Value[], listsOnly = false): ReadonlySet<Container> => {
  const seen = new Set<Container>();
  collect(seen, values);
  let entries = 0;

  for (const item of seen) {
    if (item.kind === 'list' || !listsOnly) {
      const extra = additions.get(item);
      entries +=
        (item.kind === 'list' ? item.items.length : item.entries.size) + (extra?.size ?? 0);

      if (entries > 12_000) {
        failInspection('Nested references exceed the value inspection budget.');
      }

      collect(seen, item.kind === 'list' ? item.items : item.entries.values());

      if (extra !== undefined) {
        collect(seen, extra);
      }
    }
  }

  return seen;
};

// Flat can remove any number of list layers. Retain every possible level
// without making length, order or a particular selected element authoritative.
const flattenedView = (receiver: Value): Value =>
  opaqueView(inert, [...reachable([possibleItem(receiver)], true)]);

// FlatMap flattens only arrays. Ordinary objects survive by identity.
const flattenedItem = (value: Value): Value => {
  if (value.kind === 'list') {
    return possibleItem(value);
  }

  return value.kind === 'data' && value.containers !== undefined
    ? joinedData([inert, value, possibleItem(value)])
    : value;
};

// An unknown number of accumulator steps can wrap, unwrap or select a
// nested object. A self-edge preserves those candidates at any depth.
const recursiveSelection = (values: readonly Value[]): Value => {
  const candidates = reachable(values);

  if (candidates.size === 0) {
    return inert;
  }

  const wrapper: Container = { kind: 'object', opaque: true, entries: new Map() };
  const items = [wrapper, ...candidates];
  rememberInsertions(wrapper, items);

  return joinedData([inert, ...items]);
};

const shallowCopy = (source: Value): Value => {
  if (source.kind === 'list' && source.opaque !== true) {
    return { ...source, items: [...source.items] };
  }

  if (source.kind === 'object' && source.opaque !== true) {
    return { ...source, entries: new Map(source.entries) };
  }

  return opaqueView(source);
};

export {
  shallowCopy,
  recursiveSelection,
  containersOf,
  joinedData,
  opaqueView,
  possibleItem,
  rememberInsertions,
  flattenedView,
  flattenedItem,
  reachable,
};
