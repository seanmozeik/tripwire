import type { CallArguments } from '../arguments';
import { data, requireData } from '../data';
import { joinValues } from '../evaluation/choices';
import {
  containersOf,
  possibleItem,
  recursiveSelection,
  opaqueView,
} from '../evaluation/references';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { guardIteration } from '../values';
import { dictionaryItems } from './dictionary';
import { generatorResult } from './results';

// Keep the possible elements of an iterator, never assume an exact length
// or a particular cursor. Infinite sources must go through infiniteCall.
const elements = (input: Value, lazy = true): readonly Value[] => {
  requireData([input]);

  if (lazy) {
    const source = input.kind === 'dictionary-view' ? input.receiver : input;

    for (const item of containersOf(source)) {
      guardIteration(item);
    }
  }

  const value = input.kind === 'dictionary-view' ? dictionaryItems(input) : input;

  if (value.kind === 'list' && value.opaque !== true && value.items.length <= 128) {
    return value.items;
  }

  return [possibleItem(value)];
};

const selected = (input: Value, extra: readonly Value[] = []): Value => {
  const choices = [...elements(input, false), ...extra];

  return choices.length === 0 ? data : joinValues(choices);
};

const randomSelection = (name: string, input: CallArguments): Value | null => {
  if (!['random.choice', 'random.choices', 'random.sample', 'secrets.choice'].includes(name)) {
    return null;
  }

  const { positional, keywords } = input;
  requireData([...positional, ...keywords.values()]);
  const population = positional[0] ?? keywords.get('population') ?? keywords.get('seq') ?? data;

  return name.endsWith('.choice')
    ? selected(population)
    : generatorResult(elements(population, false));
};

const chained = (sources: readonly Value[]): Value => {
  if (sources.length > 128) {
    return failInspection('Too many input iterables.');
  }

  const items: Value[] = [];

  for (const source of sources) {
    const children = elements(source);

    if (items.length + children.length > 128) {
      items.push(possibleItem(source));
    } else {
      items.push(...children);
    }
  }

  return generatorResult(items);
};

const grouped = (source: Value, name: string): Value => {
  const items = elements(source);
  const candidates = generatorResult(items);

  if (name === 'groupby') {
    return generatorResult([{ kind: 'list', items: [selected(source), candidates] }]);
  }

  return generatorResult([candidates]);
};

// Each product column has its own set of values. Represent a row once
// instead of multiplying the sizes of the input sequences.
const product = (input: CallArguments, zip: boolean): Value => {
  const { positional: args, keywords } = input;
  const repeat = keywords.get('repeat') ?? { kind: 'number', value: 1 };
  const fill = zip ? [keywords.get('fillvalue') ?? data] : [];

  if (
    repeat.kind !== 'number' ||
    repeat.value < 0 ||
    repeat.value > 32 ||
    args.length * repeat.value > 128
  ) {
    return failInspection('Product width exceeds the bounded tuple limit.');
  }

  const row = args.map((source) => {
    const values = [...elements(source), ...fill];

    return values.length === 0 ? data : joinValues(values);
  });

  const items = Array.from({ length: repeat.value }, () => row).flat();

  return generatorResult([{ kind: 'list', items }]);
};

const accumulated = (args: readonly Value[], keywords: ReadonlyMap<string, Value>): Value => {
  const [source = data] = args;
  const parts = elements(source);
  const first = keywords.get('initial') ?? data;
  const item = recursiveSelection([...parts, first]);

  return opaqueView(data, [item]);
};

const GROUPED = new Set([
  'permutations',
  'combinations',
  'combinations_with_replacement',
  'pairwise',
  'batched',
  'tee',
  'groupby',
]);

const iteration = (name: string, input: CallArguments): Value | null => {
  const { positional: args, keywords } = input;
  const [source = keywords.get('object') ?? data] = args;

  if (['cycle', 'count'].includes(name) || (name === 'islice' && source.kind === 'infinite')) {
    return null;
  }

  requireData([...args, ...keywords.values()]);

  if (GROUPED.has(name)) {
    return grouped(source, name);
  }

  switch (name) {
    case 'repeat': {
      if (args.length < 2 && !keywords.has('times')) {
        return { kind: 'infinite', item: source };
      }

      return generatorResult([source]);
    }

    case 'chain': {
      return chained(args);
    }

    case 'chain.from_iterable': {
      return chained(elements(source));
    }

    case 'compress':
    case 'islice': {
      return generatorResult(elements(source));
    }

    case 'product':
    case 'zip_longest': {
      return product(input, name === 'zip_longest');
    }

    case 'accumulate': {
      return accumulated(args, keywords);
    }

    default: {
      return null;
    }
  }
};

const iterableCall = (name: string, input: CallArguments): Value | null => {
  if (name.startsWith('itertools.')) {
    return iteration(name.slice('itertools.'.length), input);
  }

  if (name === 'collections.deque') {
    requireData([...input.positional, ...input.keywords.values()]);
    const source = input.positional[0] ?? input.keywords.get('iterable') ?? data;

    return opaqueView(source);
  }

  if (name === 'sum') {
    requireData([...input.positional, ...input.keywords.values()]);
    const [source = data, seed = input.keywords.get('start') ?? data] = input.positional;

    return recursiveSelection([seed, possibleItem(source)]);
  }

  return randomSelection(name, input);
};

const lazyMapping = (name: string): boolean =>
  [
    'map',
    'filter',
    'itertools.starmap',
    'itertools.filterfalse',
    'itertools.takewhile',
    'itertools.dropwhile',
  ].includes(name);

export { iterableCall, selected, randomSelection, lazyMapping };
