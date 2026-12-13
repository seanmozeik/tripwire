import type { Value } from '../types';

const names = new Set(['string', 'string-set', 'text', 'path', 'path-set', 'opaque-path']);

const width = (items: readonly Value[]): number => {
  let size = 0;

  for (const item of items) {
    if (item.kind === 'path-set') {
      size += item.paths.length;
    } else if (item.kind === 'string-set') {
      size += item.values.length;
    } else if (item.kind === 'path' || item.kind === 'string') {
      size += 1;
    } else {
      return Infinity;
    }
  }

  return size;
};

// An intersection is a subset of every input. Retain the smallest complete
// set of immutable names. A difference can lose any number of candidates,
// but uncertain membership cannot justify dropping even one of them here.
const setCandidates = (operation: string, inputs: readonly Value[]): Value | null => {
  const intersection = operation === 'intersection' || operation === '&';
  const difference = operation === 'difference' || operation === '-';

  if (
    !intersection &&
    !difference &&
    !['set', 'frozenset', 'union', 'symmetric_difference', '|', '^'].includes(operation)
  ) {
    return null;
  }

  let items: readonly Value[] = [];

  for (const [index, source] of inputs.entries()) {
    if (
      source.kind !== 'list' ||
      source.opaque === true ||
      source.items.length > 128 ||
      !source.items.every((item) => names.has(item.kind))
    ) {
      return null;
    }

    if (index === 0 || (intersection && width(source.items) < width(items))) {
      ({ items } = source);
    } else if (!intersection && !difference) {
      if (items.length + source.items.length > 128) {
        return null;
      }

      items = items.concat(source.items);
    }
  }

  return { kind: 'list', unordered: true, items };
};

export { setCandidates };
