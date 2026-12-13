import { data, isData, requireData } from './data';
import { containersOf } from './evaluation/references';
import { zippedSequence } from './literal-data';
import { selected } from './python/iterables';
import { failInspection } from './syntax';
import type { Value } from './types';
import { guardIteration } from './values';

// An infinite source is never inert. Only a finite slice or a zip with
// another bounded input can consume it, and both retain element aliases.
const infiniteCall = (name: string, args: readonly Value[]): Value | null => {
  const [first] = args;

  if (name === 'itertools.count' || name === 'itertools.cycle') {
    requireData(args);

    if (name === 'itertools.cycle' && first !== undefined) {
      for (const source of containersOf(first)) {
        guardIteration(source);
      }

      return { kind: 'infinite', item: selected(first) };
    }

    return { kind: 'infinite', item: data };
  }

  if (name === 'itertools.repeat' && args.length === 1) {
    requireData(args);

    return { kind: 'infinite', item: first ?? data };
  }

  if (name === 'itertools.islice' && first?.kind === 'infinite') {
    requireData(args.slice(1));
    const stop = args.length === 2 ? args[1] : args[2];

    if (args.length > 4 || stop?.kind !== 'number' || stop.value < 0) {
      return failInspection('An infinite iterator needs a finite slice stop.');
    }

    return { kind: 'list', items: [first.item], unordered: true };
  }

  if (
    name === 'zip' &&
    args.some((arg) => arg.kind === 'infinite') &&
    args.some((arg) => isData(arg))
  ) {
    const bounded = args.map((arg): Value =>
      arg.kind === 'infinite' ? { kind: 'list', items: [arg.item], unordered: true } : arg,
    );

    requireData(bounded);

    return zippedSequence(bounded);
  }

  return null;
};

export { infiniteCall };
