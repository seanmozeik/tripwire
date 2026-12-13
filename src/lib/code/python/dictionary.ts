import { possibleItem } from '../evaluation/references';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue } from '../values';

const dictionaryView = (receiver: Value, name: string, args: readonly Value[]): Value | null => {
  if (
    (receiver.kind !== 'object' &&
      !(receiver.kind === 'data' && receiver.containers !== undefined)) ||
    !['keys', 'values', 'items'].includes(name)
  ) {
    return null;
  }

  if (args.length > 0) {
    return failInspection('Dictionary views accept no arguments.');
  }

  const mode = name === 'keys' || name === 'values' ? name : 'items';

  return { kind: 'dictionary-view', receiver, mode };
};

const dictionaryItems = (view: Extract<Value, { kind: 'dictionary-view' }>): Value => {
  if (view.receiver.kind === 'data' || view.receiver.opaque === true) {
    return { kind: 'list', unordered: true, items: [possibleItem(view)] };
  }

  if (view.receiver.entries.size > 128) {
    return failInspection('Dictionary view iteration needs unchanged bounded literal entries.');
  }

  const items = [...view.receiver.entries].map(([key, value]): Value => {
    if (view.mode === 'keys') {
      return textValue(key);
    }

    return view.mode === 'values' ? value : { kind: 'list', items: [textValue(key), value] };
  });

  return { kind: 'list', items };
};

export { dictionaryView, dictionaryItems };
