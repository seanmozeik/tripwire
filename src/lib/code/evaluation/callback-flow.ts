import type { CallArguments } from '../arguments';
import type { ControlContext, EvaluationSnapshot } from '../control';
import type { Value } from '../types';

const SHORT_CIRCUIT = new Set(['some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex']);

const ITERATORS = new Set([
  'forEach',
  'map',
  'flatMap',
  'filter',
  'reduce',
  'sort',
  'replace',
  'replaceAll',
]);

// The first decisive result stops a search. All callbacks still undergo
// inspection, but no later iteration can erase an earlier possible exit.
const callbackExits = (
  fn: Value,
  args: CallArguments,
  control: () => ControlContext,
): EvaluationSnapshot[] | undefined => {
  if (fn.kind === 'symbol') {
    if (
      ['Map.groupBy', 'functools.reduce'].includes(fn.name) ||
      (fn.name === 'Array.from' && args.positional.length > 1) ||
      (['min', 'max', 'sorted'].includes(fn.name) && args.keywords.has('key'))
    ) {
      return [control().snapshot()];
    }

    return undefined;
  }

  if (fn.kind !== 'method') {
    return undefined;
  }

  const early = SHORT_CIRCUIT.has(fn.name);

  if (!early && !ITERATORS.has(fn.name)) {
    return undefined;
  }

  const source = fn.receiver;

  if (
    source.kind !== 'list' ||
    source.opaque === true ||
    source.unordered === true ||
    source.items.length === 0 ||
    (fn.name === 'reduce' && source.items.length === 1 && args.positional.length === 1) ||
    fn.name === 'sort'
  ) {
    return [control().snapshot()];
  }

  return early && source.items.length > 1 ? [] : undefined;
};

const closure = (value: Value | undefined): boolean =>
  value?.kind === 'closure' || value?.kind === 'closure-set';

const functionEntry = (item: Value): boolean =>
  closure(item) ||
  (item.kind === 'list' &&
    item.opaque !== true &&
    item.unordered !== true &&
    item.items.length === 2 &&
    item.items[0]?.kind === 'string' &&
    closure(item.items[1]));

// Only direct callbacks may consume a table of functions. The functions
// keep their identity through parameter binding and are checked on each call.
const callableSequence = (value: Value, member: string): boolean =>
  value.kind === 'list' &&
  value.opaque !== true &&
  value.unordered !== true &&
  value.items.length > 0 &&
  value.items.length <= 128 &&
  ['map', 'flatMap', 'forEach'].includes(member) &&
  value.items.every(functionEntry);

export { callbackExits, callableSequence };
