import { data, isData, requireData } from './data';
import type { Value } from './types';

const INFINITE: Value = { kind: 'infinite' };

const isBounded = (value: Value): boolean =>
  value.kind === 'list' || value.kind === 'string' || (value.kind !== 'infinite' && isData(value));

// `itertools.count`, `cycle`, and a `repeat` with no count never end. The value is not data, so
// list(), sum(), enumerate(), a loop, or any other consumer is refused. Only `islice` and a
// `zip` that also has a bounded sequence cut it short.
const infiniteCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'itertools.count' || name === 'itertools.cycle') {
    requireData(args);

    return INFINITE;
  }

  if (name === 'itertools.repeat' && args.length === 1) {
    requireData(args);

    return INFINITE;
  }

  if (name === 'itertools.islice' && args[0]?.kind === 'infinite') {
    requireData(args.slice(1));

    return data;
  }

  if (name === 'zip' && args.some((arg) => arg.kind === 'infinite')) {
    const others = args.filter((arg) => arg.kind !== 'infinite');

    if (others.some((arg) => isBounded(arg))) {
      requireData(others);

      return data;
    }
  }

  return null;
};

export { infiniteCall };
