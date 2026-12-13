import type { CallArguments } from '../arguments';
import { data, requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { symbol, valueString } from '../values';
import { joinValues } from './choices';
import { possibleItem, opaqueView, joinedData, containersOf } from './references';

type Invoke = (callback: Value, values: readonly Value[], repeated?: boolean) => Value;

const awaited = (value: Value): Value => (value.kind === 'promise' ? value.result : value);

// A rejected object can reappear in catch, then's second handler or
// allSettled. Keep its identity without assuming a particular error.
const reason = (value: Value): Value =>
  value.kind === 'promise' ? (value.rejection ?? data) : joinedData([data, value]);

const promise = (result: Value, failures: readonly Value[] = []): Value => {
  if (failures.length === 0) {
    return result.kind === 'promise' ? result : { kind: 'promise', result };
  }

  const rejection = joinedData([
    data,
    ...failures,
    ...(result.kind === 'promise' ? [reason(result)] : []),
  ]);

  return {
    kind: 'promise',
    result: awaited(result),
    ...(containersOf(rejection).length > 0 && { rejection }),
  };
};

const chain = (
  fn: Extract<Value, { kind: 'method' }>,
  args: readonly Value[],
  defer: Invoke,
): Value | null => {
  if (!['then', 'catch', 'finally'].includes(fn.name)) {
    return null;
  }

  const { receiver } = fn;

  if (receiver.kind !== 'promise' && receiver.kind !== 'data' && receiver.kind !== 'text') {
    return failInspection('Promise callbacks need an inspected receiver.');
  }

  const result = receiver.kind === 'promise' ? receiver.result : joinedData([data, receiver]);
  const rejected = reason(receiver);

  if (args.length > (fn.name === 'then' ? 2 : 1)) {
    return failInspection('Unexpected promise callbacks.');
  }

  const [first, second] = args;

  if (first === undefined) {
    return promise(result, [rejected]);
  }

  const values = fn.name === 'finally' ? [] : [fn.name === 'then' ? result : rejected];
  const returned = defer(first, values);
  requireData([returned]);

  if (second !== undefined) {
    const recovered = defer(second, [rejected]);
    requireData([recovered]);

    return promise(joinValues([awaited(returned), awaited(recovered)]), [
      reason(returned),
      reason(recovered),
    ]);
  }

  if (fn.name === 'finally') {
    return promise(result, [rejected, reason(returned)]);
  }

  return fn.name === 'then'
    ? promise(returned, [rejected])
    : promise(joinValues([result, awaited(returned)]), [reason(returned)]);
};

const settled = (candidate: Value, error: Value): Value => ({
  kind: 'object',
  entries: new Map([
    ['value', joinedData([data, candidate])],
    ['reason', error],
  ]),
});

const aggregate = (name: string, args: readonly Value[]): Value => {
  const [items] = args;
  requireData(args);

  if (items === undefined) {
    return promise(data);
  }

  if (items.kind === 'list' && items.opaque !== true && items.items.length <= 128) {
    const results = items.items.map((item) => awaited(item));
    const errors = items.items.map((item) => reason(item));

    if (name === 'Promise.race' || name === 'Promise.any') {
      return promise(results.length === 0 ? data : joinValues(results), errors);
    }

    const all = name === 'Promise.all';
    const rows = all ? results : results.map((item, i) => settled(item, errors[i] ?? data));

    return promise(
      { kind: 'list', items: rows, ...(items.unordered === true && { unordered: true }) },
      all ? errors : [],
    );
  }

  const candidate = possibleItem(items);

  if (name === 'Promise.all') {
    return promise(opaqueView(items), [candidate]);
  }

  if (name === 'Promise.allSettled') {
    return promise(opaqueView(data, [settled(candidate, candidate)]));
  }

  return promise(candidate, [candidate]);
};

// A resolver belongs to one executor. Calls reached while inspecting that
// executor (including scheduled callbacks) contribute possible settlements.
// Escaping it to a later call cannot establish a result retroactively.
const executor = (args: readonly Value[], invoke: Invoke): Value => {
  const [body] = args;

  if (args.length !== 1 || body?.kind !== 'closure') {
    return failInspection('A promise executor must be an inspected function.');
  }

  const resolve: Value = { kind: 'promise-settler', values: [], active: true };
  const reject: Value = { kind: 'promise-settler', values: [], active: true };
  requireData([invoke(body, [resolve, reject], false)]);
  resolve.active = false;
  reject.active = false;
  const outcomes = resolve.values.map((item) => awaited(item));
  const failures = [...reject.values, ...resolve.values.map((item) => reason(item))];

  return promise(outcomes.length === 0 ? data : joinValues(outcomes), failures);
};

const promiseCall = (name: string, args: readonly Value[], invoke: Invoke): Value | null => {
  if (name === 'Promise') {
    return executor(args, invoke);
  }

  if (name === 'Promise.resolve' || name === 'Promise.reject') {
    requireData(args);

    return name === 'Promise.resolve' ? promise(args[0] ?? data) : promise(data, [args[0] ?? data]);
  }

  if (['Promise.all', 'Promise.allSettled', 'Promise.race', 'Promise.any'].includes(name)) {
    return aggregate(name, args);
  }

  return null;
};

const schedule = (name: string, args: readonly Value[], defer: Invoke): Value | null => {
  if (
    ['setTimeout', 'setInterval', 'setImmediate', 'queueMicrotask', 'process.nextTick'].includes(
      name,
    )
  ) {
    const [callback, ...rest] = args;
    requireData(rest);

    if (callback === undefined) {
      return failInspection('Missing scheduled callback.');
    }

    const skip = name === 'setTimeout' || name === 'setInterval' ? 1 : 0;
    requireData([defer(callback, rest.slice(skip))]);

    return data;
  }

  if (name === 'process.stdin.setEncoding') {
    valueString(args[0]);
    requireData(args);

    return symbol('process.stdin');
  }

  if (['process.once', 'process.on', 'process.stdin.once', 'process.stdin.on'].includes(name)) {
    const [event, callback] = args;

    if (args.length !== 2 || event?.kind !== 'string' || callback === undefined) {
      return failInspection('Unresolved event or callback.');
    }

    requireData([defer(callback, [data])]);

    return symbol(name.startsWith('process.stdin.') ? 'process.stdin' : 'process');
  }

  return null;
};

const CALLBACKS = new Set([
  'child_process.exec',
  'child_process.execFile',
  'fs.readFile',
  'fs.writeFile',
  'fs.appendFile',
  'fs.unlink',
  'fs.rm',
  'fs.rmdir',
  'fs.rename',
  'fs.copyFile',
  'fs.truncate',
  'fs.readdir',
  'fs.stat',
  'fs.lstat',
  'fs.mkdir',
]);

interface AsyncContext {
  readonly callback: Invoke;
  readonly deferred: Invoke;
}

const asyncCall = (
  fn: Value,
  input: CallArguments,
  context: AsyncContext,
  run: (input: CallArguments) => Value,
): Value | null => {
  const args = input.positional;

  if (fn.kind === 'promise-settler') {
    requireData(args);

    if (!fn.active || fn.values.length >= 128) {
      return failInspection('Promise settlement is outside the inspected executor.');
    }

    fn.values.push(args[0] ?? data);

    return data;
  }

  if (fn.kind === 'method') {
    return chain(fn, args, context.deferred);
  }

  if (fn.kind !== 'symbol') {
    return null;
  }

  const { name } = fn;
  const last = args.at(-1);

  if (CALLBACKS.has(name) && last?.kind === 'closure') {
    const result = run({ ...input, positional: args.slice(0, -1) });

    if (name.startsWith('child_process.')) {
      requireData([context.deferred(last, [data, data, data])]);

      return result;
    }

    const output = ['fs.readFile', 'fs.readdir', 'fs.stat', 'fs.lstat'].includes(name)
      ? [data, result]
      : [data];

    requireData([context.deferred(last, output)]);

    return data;
  }

  return promiseCall(name, args, context.callback) ?? schedule(name, args, context.deferred);
};

export { asyncCall, awaited, promise };
