import { data, requireData, text } from '../data';
import { possibleItem } from '../evaluation/references';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { invalidateContainer } from '../values';

const URI_CONVERSIONS = new Set([
  'encodeURIComponent',
  'decodeURIComponent',
  'encodeURI',
  'decodeURI',
  'atob',
  'btoa',
]);

const assignObject = (args: readonly Value[]): Value => {
  const [target] = args;

  if (target?.kind !== 'object' || target.opaque === true) {
    return failInspection('Object.assign needs a plain, known destination.');
  }

  requireData(args);
  // Object.assign mutates aliases. No pre-call property may justify a later
  // command, path or callback even if the assigned value is runtime JSON.
  invalidateContainer(
    target,
    args.slice(1).map((item) => possibleItem(item)),
  );

  return target;
};

const platformCall = (name: string, args: readonly Value[]): Value | null => {
  if (URI_CONVERSIONS.has(name)) {
    requireData(args);

    return text;
  }

  if (name === 'Object.assign') {
    return assignObject(args);
  }

  if (name === 'callable' && args.length === 1) {
    // Python checks the call slot without invoking it.
    return data;
  }

  if (name === 'hasattr' && args.length === 2) {
    const [value, key] = args;

    if (
      value === undefined ||
      key?.kind !== 'string' ||
      (key.value.startsWith('_') &&
        !['__len__', '__iter__', '__getitem__', '__contains__'].includes(key.value))
    ) {
      return failInspection('Dynamic attribute inspection requires review.');
    }

    requireData([value]);

    return data;
  }

  return null;
};

export { platformCall };
