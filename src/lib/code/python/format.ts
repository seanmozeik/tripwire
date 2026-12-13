import type { SyntaxNode } from '@lezer/common';

import { formatValue } from '../containers';
import { Interpolation } from '../evaluation/choices';
import { scalarText } from '../literals/scalar';
import { children, decodeEscapes, failInspection } from '../syntax';
import type { Value } from '../types';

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
  const result = new Interpolation();
  // The shared inspector traverses every conversion and nested format expression.
  // Cache each value so building a concrete literal does not repeat its effects.
  const values = new Map<number, Value>();
  formatValue(node, (part) => {
    const value = evaluate(part);
    values.set(part.from, value);

    return value;
  });

  for (const replacement of children(node).filter((part) => part.name === 'FormatReplacement')) {
    const chunk = literal(sourceText.slice(cursor, replacement.from));
    const fields = children(replacement).filter((part) => !['{', '}'].includes(part.name));
    const value = fields[0] === undefined ? undefined : values.get(fields[0].from);

    const rendered = value?.kind === 'string-set' ? value.values : scalarText(value);
    const [, conversion] = fields;

    const plain =
      fields.length === 1 ||
      (fields.length === 2 &&
        conversion?.name === 'FormatConversion' &&
        sourceText.slice(conversion.from, conversion.to) === '!s');

    result.append(chunk, plain ? rendered : null);
    cursor = replacement.to;
  }

  return result.finish(literal(sourceText.slice(cursor, node.to - delimiter.length)));
};

export { formattedString };
