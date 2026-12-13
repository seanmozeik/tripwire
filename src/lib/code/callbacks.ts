import type { CallArguments } from './arguments';
import { data, requireData, text } from './data';
import { callableSequence } from './evaluation/callback-flow';
import { keyedMethod, groupBy } from './evaluation/keyed';
import {
  possibleItem,
  opaqueView,
  flattenedItem,
  recursiveSelection,
  containersOf,
} from './evaluation/references';
import { zippedSequence } from './literal-data';
import { fromArrayLike } from './literals/indices';
import { selectedElement } from './python/collections';
import { lazyMapping } from './python/iterables';
import { failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { invalidateContainer, revision } from './values';

const containerMutated = (value: Extract<Value, { kind: 'list' }>): boolean =>
  value.opaque === true;

type Invoke = (fn: Value, args: readonly Value[], repeated?: boolean) => Value;

const collectResult = (
  mapped: Value[],
  collect: string | undefined,
  item: Value,
  accumulator: Value,
): void => {
  if (collect === 'map') {
    mapped.push(accumulator);
  } else if (collect === 'filter') {
    if (accumulator.kind !== 'boolean' || accumulator.value) {
      mapped.push(item);
    }
  } else if (collect === 'flatMap') {
    if (
      accumulator.kind === 'list' &&
      accumulator.opaque !== true &&
      accumulator.unordered !== true
    ) {
      mapped.push(...accumulator.items);
    } else {
      mapped.push(flattenedItem(accumulator));
    }

    if (mapped.length > 128) {
      return failInspection('Callback exceeds the bounded iteration limit.');
    }
  }
};

const REVERSE_SEARCH = new Set<string | undefined>(['findLast', 'findLastIndex']);

const callbackItems = (receiver: Extract<Value, { kind: 'list' }>) => ({
  items: receiver.items.length === 0 ? [data] : receiver.items,
  uncertain: receiver.unordered === true || receiver.items.length === 0,
});

// Visit each item in the method's iteration order. Mutation invalidates the shared
// container object, including through aliases, before another item is trusted.
const literalCallbacks = (
  receiver: Value,
  callback: Value,
  invoke: Invoke,
  reducer = false,
  initial?: Value,
  collect?: string,
): Value | null => {
  if (receiver.kind !== 'list' || receiver.opaque === true) {
    return null;
  }

  if (receiver.items.length > 128) {
    return failInspection('Callback exceeds the bounded iteration limit.');
  }

  const { items, uncertain } = callbackItems(receiver);

  if (uncertain && reducer) {
    return null;
  }

  let accumulator = initial ?? receiver.items[0] ?? data;
  const start = reducer && initial === undefined ? 1 : 0;

  if (start === 1 && receiver.items.length === 1) {
    // The callback would be skipped, but every supplied body must still
    // pass inspection. The sole item is the only possible return value.
    requireData([invoke(callback, [accumulator, accumulator, data, receiver], true)]);

    return accumulator;
  }

  const mapped: Value[] = [];

  const backwards = REVERSE_SEARCH.has(collect);

  for (let offset = start; offset < items.length; offset += 1) {
    const index = backwards ? items.length - 1 - offset : offset;
    const item = items[index] ?? data;
    const position: Value = uncertain ? data : { kind: 'number', value: index };
    accumulator = invoke(
      callback,
      reducer ? [accumulator, item, position, receiver] : [item, position, receiver],
      uncertain,
    );
    requireData([accumulator]);

    collectResult(mapped, collect, item, accumulator);

    if (containerMutated(receiver)) {
      return failInspection('Mutation of a callback receiver changes the iteration bounds.');
    }
  }

  return callbackResult(
    mapped,
    uncertain,
    collect,
    receiver.items.length,
    reducer ? accumulator : searchResult(collect, receiver),
  );
};

const searchResult = (method: string | undefined, receiver: Value): Value =>
  method === 'find' || method === 'findLast' ? possibleItem(receiver) : data;

const callbackResult = (
  mapped: Value[],
  uncertain: boolean,
  collect: string | undefined,
  length: number,
  fallback: Value,
): Value => {
  if (mapped.length > 0 && length > 0) {
    return {
      kind: 'list',
      items: mapped,
      ...((uncertain || collect !== 'map') && { unordered: true }),
    };
  }

  return fallback;
};

const replacementCallback = (
  fn: Extract<Value, { kind: 'method' }>,
  input: CallArguments,
  invoke: Invoke,
): Value | null => {
  if (
    ['replace', 'replaceAll', 'sub', 'subn'].includes(fn.name) &&
    input.positional.some((value) => value.kind === 'closure')
  ) {
    requireData([fn.receiver]);
    const index = ['sub', 'subn'].includes(fn.name) ? 0 : 1;
    const callback = input.positional[index];
    requireData(input.positional.filter((_, position) => position !== index));
    requireData([...input.keywords.values()]);

    if (callback?.kind !== 'closure') {
      return failInspection('Unresolved replacement callback.');
    }

    const bytes = fn.receiver.kind === 'builtin' && fn.receiver.name === 'python-bytes-regex';

    const argument: Value = ['sub', 'subn'].includes(fn.name)
      ? { kind: 'builtin', name: bytes ? 'python-bytes-match' : 'python-match' }
      : data;

    requireData([invoke(callback, [argument])]);

    if (fn.name === 'subn') {
      return data;
    }

    return bytes ? { kind: 'bytes' } : text;
  }

  return null;
};

const checkReceiver = (
  fn: Extract<Value, { kind: 'method' }>,
  callback: Value | undefined,
  language: CodeLanguage,
): void => {
  if (
    language !== 'python' &&
    (callback?.kind === 'closure' || callback?.kind === 'closure-set') &&
    callableSequence(fn.receiver, fn.name)
  ) {
    return;
  }

  requireData([fn.receiver]);
};

const methodCallback = (
  fn: Extract<Value, { kind: 'method' }>,
  input: CallArguments,
  invoke: Invoke,
  language: CodeLanguage,
): Value | null => {
  const replacement = replacementCallback(fn, input, invoke);

  if (replacement !== null) {
    return replacement;
  }

  if (
    ![
      'map',
      'filter',
      'forEach',
      'some',
      'every',
      'find',
      'findLast',
      'findIndex',
      'findLastIndex',
      'flatMap',
      'reduce',
      'sort',
    ].includes(fn.name)
  ) {
    return null;
  }

  if (fn.name === 'find' && language === 'python') {
    return null;
  }

  const [positional, ...rest] = input.positional;
  const callback = input.keywords.get('key') ?? positional;
  checkReceiver(fn, callback, language);

  for (const [name, value] of input.keywords) {
    if (name !== 'key' || fn.name !== 'sort') {
      requireData([value]);
    }
  }

  if (fn.name === 'sort') {
    invalidateContainer(fn.receiver);
  }

  if (callback === undefined && fn.name === 'sort') {
    return language === 'python' ? data : fn.receiver;
  }

  if (callback === undefined) {
    return failInspection('Missing callback.');
  }

  requireData(rest);

  if (fn.name !== 'sort') {
    const literal = literalCallbacks(
      fn.receiver,
      callback,
      invoke,
      fn.name === 'reduce',
      rest[0],
      fn.name,
    );

    if (literal !== null) {
      return literal;
    }
  }

  return unknownCallback(fn, input, callback, invoke, language);
};

// A reducer can return the seed unchanged, select a nested item, or
// carry a captured object into a later iteration. Inspect a later call
// as well when the first result introduces mutable state.
const unknownReduction = (
  input: Value,
  seed: Value | undefined,
  callback: Value,
  invoke: Invoke,
): Value => {
  const item = possibleItem(input);
  const initial = recursiveSelection([seed ?? item, item]);
  const first = invoke(callback, [initial, item, data, input]);
  requireData([first]);

  if (containersOf(first).length === 0) {
    return initial;
  }

  const later = recursiveSelection([initial, first]);
  const last = invoke(callback, [later, item, data, input]);
  requireData([last]);

  return recursiveSelection([later, last]);
};

const unknownCallback = (
  fn: Extract<Value, { kind: 'method' }>,
  input: CallArguments,
  callback: Value,
  invoke: Invoke,
  language: CodeLanguage,
): Value => {
  const item = possibleItem(fn.receiver);
  const before = revision(fn.receiver);

  const comparison = language === 'python' ? [item] : [item, item];
  const parameters = fn.name === 'sort' ? comparison : [item, data, fn.receiver];

  const result =
    fn.name === 'reduce'
      ? unknownReduction(fn.receiver, input.positional[1], callback, invoke)
      : invoke(callback, parameters);

  requireData([result]);

  if (revision(fn.receiver) !== before) {
    return failInspection('Mutation of a callback receiver changes the iteration bounds.');
  }

  if (fn.name === 'reduce') {
    return result;
  }

  if (fn.name === 'find' || fn.name === 'findLast') {
    return item;
  }

  if (fn.name === 'sort' && language !== 'python') {
    return fn.receiver;
  }

  if (fn.name === 'flatMap') {
    return opaqueView(fn.receiver, [flattenedItem(result)]);
  }

  return ['filter', 'map'].includes(fn.name) ? opaqueView(fn.receiver, [result]) : data;
};

const scheduledCallback = (name: string, input: CallArguments, invoke: Invoke): Value | null => {
  const args = input.positional;

  if (name === 'asyncio.run') {
    const index = 0;
    const callback = args[index];
    requireData(args.filter((_, position) => position !== index));

    if (callback?.kind !== 'closure' || input.keywords.size > 0) {
      return failInspection('Scheduling requires an inspected closure.');
    }

    requireData([invoke(callback, [])]);

    return data;
  }

  return null;
};

const mapInputs = (inputs: readonly Value[]): Value => {
  const [first] = inputs;

  if (first === undefined || inputs.length > 32) {
    return failInspection('Mapping requires bounded input sequences.');
  }

  requireData(inputs);

  if (inputs.length === 1) {
    return first;
  }

  // A Python map over multiple sources stops at the shortest one.
  return zippedSequence(inputs);
};

const pythonMap = (name: string, input: CallArguments, invoke: Invoke): Value => {
  const [callback, ...sources] = input.positional;

  if (
    callback === undefined ||
    sources.length === 0 ||
    (name !== 'map' && sources.length !== 1) ||
    [...input.keywords.keys()].some((key) => name !== 'map' || key !== 'strict')
  ) {
    return failInspection('Mapping requires inspected iterables and a callback.');
  }

  requireData([...input.keywords.values()]);

  const receiver = mapInputs(
    sources.map((source) =>
      source.kind === 'symbol' && source.name === 'sys.stdin' ? data : source,
    ),
  );

  const expanded = name === 'itertools.starmap';
  const predicate = name !== 'map' && !expanded;

  const apply: Invoke = (fn, values, repeated) => {
    const item = values[0] ?? data;

    if (expanded) {
      if (
        item.kind !== 'list' ||
        item.opaque === true ||
        item.unordered === true ||
        item.items.length > 128
      ) {
        return failInspection('Star mapping needs a bounded tuple of arguments.');
      }

      return invoke(fn, item.items, repeated);
    }

    if (sources.length === 1) {
      const result = invoke(fn, [item], repeated);

      if (predicate && name !== 'filter') {
        // Take/drop predicates can stop on a previous element. Retain
        // the entire input set while checking each possible invocation.
        requireData([result]);

        return data;
      }

      return result;
    }

    if (
      item.kind === 'list' &&
      item.opaque !== true &&
      item.unordered !== true &&
      item.items.length === sources.length
    ) {
      return invoke(fn, item.items, repeated);
    }

    return invoke(
      fn,
      sources.map((source) => possibleItem(source)),
      true,
    );
  };

  const literal = literalCallbacks(
    receiver,
    callback,
    apply,
    false,
    undefined,
    predicate ? 'filter' : 'map',
  );

  // LazyPython keeps the inputs and captures stable whenever a concrete
  // result is used. A shared iterator can still have advanced by any amount.
  if (
    literal?.kind === 'list' &&
    literal.items.some((item) => item.kind !== 'data' || item.containers !== undefined)
  ) {
    return { ...literal, unordered: true };
  }

  const output =
    literal === null ? apply(callback, [possibleItem(receiver)]) : possibleItem(literal);

  requireData([output]);

  return opaqueView(receiver, [output]);
};

const pythonLiteralCallback = (
  name: string,
  input: CallArguments,
  invoke: Invoke,
): Value | null => {
  const args = input.positional;

  if (lazyMapping(name)) {
    return pythonMap(name, input, invoke);
  }

  if (['sorted', 'min', 'max'].includes(name) && input.keywords.has('key')) {
    const callback = input.keywords.get('key');
    requireData(args);

    for (const [key, value] of input.keywords) {
      if (key !== 'key') {
        requireData([value]);
      }
    }

    if (callback !== undefined) {
      const source: Value =
        args.length > 1 && name !== 'sorted' ? { kind: 'list', items: args } : (args[0] ?? data);

      const literal = literalCallbacks(source, callback, (fn, values, repeated) =>
        invoke(fn, values.slice(0, 1), repeated),
      );

      if (literal === null) {
        requireData([invoke(callback, [possibleItem(source)])]);
      }
    }

    return selectedElement(name, input);
  }

  return null;
};

const serializationCallback = (
  name: string,
  input: CallArguments,
  invoke: Invoke,
): Value | null => {
  const args = input.positional;
  const [, callback] = args;

  if (callback?.kind !== 'closure' || !['JSON.stringify', 're.sub', 're.subn'].includes(name)) {
    return null;
  }

  requireData([args[0] ?? data, ...args.slice(2), ...input.keywords.values()]);

  const bytes = args[0]?.kind === 'bytes' || args[2]?.kind === 'bytes';
  const match: Value = { kind: 'builtin', name: bytes ? 'python-bytes-match' : 'python-match' };

  requireData([invoke(callback, name === 'JSON.stringify' ? [text, data] : [match])]);

  if (name === 're.subn') {
    return data;
  }

  return name === 're.sub' && bytes ? { kind: 'bytes' } : text;
};

const arrayFrom = (args: readonly Value[], invoke: Invoke): Value | null => {
  const items = fromArrayLike(args[0]);
  const [source = data, callback, ...rest] = args;
  requireData([source, ...rest]);

  if (items === null) {
    if (callback === undefined) {
      return opaqueView(source);
    }

    const before = revision(source);
    const item = invoke(callback, [possibleItem(source), data]);
    requireData([item]);

    if (revision(source) !== before) {
      return failInspection('Mutation changes the candidates of Array.from.');
    }

    return opaqueView(source, [item]);
  }

  if (callback === undefined) {
    return {
      kind: 'list',
      items: [...items.items],
      ...(items.unordered === true && { unordered: true }),
    };
  }

  return literalCallbacks(
    items,
    callback,
    (fn, values, repeated) => invoke(fn, values.slice(0, 2), repeated),
    false,
    undefined,
    'map',
  );
};

const namedCallback = (name: string, input: CallArguments, invoke: Invoke): Value | null => {
  const args = input.positional;
  const scheduled = scheduledCallback(name, input, invoke);

  if (scheduled !== null) {
    return scheduled;
  }

  const literal = pythonLiteralCallback(name, input, invoke);

  if (literal !== null) {
    return literal;
  }

  if (name === 'collections.defaultdict') {
    const [factory, ...initial] = args;

    // A closure factory runs like any other callback, so its effects are inspected here.
    if (factory?.kind === 'closure' && input.keywords.size === 0 && initial.length <= 1) {
      requireData([...initial, invoke(factory, [])]);

      return data;
    }
  }

  if (name === 'Array.from') {
    return arrayFrom(args, invoke);
  }

  if (name === 'functools.reduce') {
    const [callback, sequence, initial = input.keywords.get('initial')] = args;
    requireData([...args.slice(1), ...input.keywords.values()]);

    if (callback === undefined || sequence === undefined || args.length > 3) {
      return failInspection('Reduction requires an inspected sequence and callback.');
    }

    const apply: Invoke = (fn, values, repeated) => invoke(fn, values.slice(0, 2), repeated);

    return (
      literalCallbacks(sequence, callback, apply, true, initial) ??
      unknownReduction(sequence, initial, callback, apply)
    );
  }

  return serializationCallback(name, input, invoke);
};

const callbackCall = (
  fn: Value,
  input: CallArguments,
  invoke: Invoke,
  language: CodeLanguage,
): Value | null => {
  if (fn.kind === 'method') {
    return keyedMethod(fn, input.positional, invoke) ?? methodCallback(fn, input, invoke, language);
  }

  if (fn.kind === 'symbol' && fn.name === 'Map.groupBy') {
    return groupBy(input.positional, invoke);
  }

  return fn.kind === 'symbol' ? namedCallback(fn.name, input, invoke) : null;
};

export { callbackCall };
