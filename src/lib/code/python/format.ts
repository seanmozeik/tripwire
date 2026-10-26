import type { SyntaxNode } from '@lezer/common';

import { formatValue } from '../containers';
import { text as unknownText } from '../data';
import { children, decodeEscapes, failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue } from '../values';

const formattedString = (
  node: SyntaxNode,
  sourceText: string,
  evaluate: (node: SyntaxNode) => Value,
): Value => {
  const source = sourceText.slice(node.from, node.to);
  const prefix = /^(?<prefix>[fr]+)(?<delimiter>["']{1,3})/iu.exec(source);

  if (prefix === null) {
    return failInspection('Unsupported formatted string.');
  }

  const delimiter = prefix.groups?.['delimiter'] ?? '';
  const raw = /r/iu.test(prefix.groups?.['prefix'] ?? '');

  const literal = (chunk: string): string => {
    const unescaped = chunk.replaceAll('{{', '{').replaceAll('}}', '}');

    return raw ? unescaped : decodeEscapes(unescaped);
  };

  let cursor = node.from + prefix[0].length;
  let resolved = true;
  let result = '';
  // The shared inspector traverses every conversion and nested format expression.
  // Cache each value so building a concrete literal does not repeat its effects.
  const values = new Map<number, Value>();
  formatValue(node, (part) => {
    const value = evaluate(part);
    values.set(part.from, value);

    return value;
  });

  for (const replacement of children(node).filter((part) => part.name === 'FormatReplacement')) {
    result += literal(sourceText.slice(cursor, replacement.from));
    const fields = children(replacement).filter((part) => !['{', '}'].includes(part.name));
    const value = fields[0] === undefined ? undefined : values.get(fields[0].from);

    if (fields.length !== 1 || (value?.kind !== 'string' && value?.kind !== 'number')) {
      resolved = false;
    } else {
      result += String(value.value);
    }

    cursor = replacement.to;
  }

  result += literal(sourceText.slice(cursor, node.to - delimiter.length));

  return resolved ? textValue(result) : unknownText;
};

export { formattedString };
