import type { SyntaxNode } from '@lezer/common';

import { requireData } from '../data';
import { literalSlice } from '../literal-data';
import { indexedValue } from '../members';
import { children, failInspection } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { opaqueView } from './references';

interface AccessContext {
  readonly language: CodeLanguage;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly text: (node: SyntaxNode) => string;
  readonly property: (value: Value, member: string) => Value;
  readonly optional: (node: SyntaxNode) => Value;
}

const accessMember = (node: SyntaxNode, context: AccessContext): Value => {
  const parts = children(node);
  const [receiver, separator, property] = parts;

  if (receiver === undefined || property === undefined || separator === undefined) {
    return failInspection('Computed property access is not inspected.');
  }

  const value = context.evaluate(receiver);

  if (
    context.language === 'python' &&
    context.text(separator) === '[' &&
    parts.some((part) => part.name === ':')
  ) {
    const bounds = parts.slice(2, -1).filter((part) => part.name !== ':');
    const evaluated = bounds.map((part) => context.evaluate(part));
    requireData([value, ...evaluated]);

    if (parts.filter((part) => part.name === ':').length === 1) {
      return property.name === ':'
        ? literalSlice(value, undefined, evaluated[0])
        : literalSlice(value, evaluated[0], evaluated[1]);
    }

    return opaqueView(value);
  }

  if (context.text(separator) === '[' && parts.length === 4) {
    return indexedValue(value, context.evaluate(property), context.language);
  }

  if (separator.name === '?.' && property.name === '[') {
    const index = parts.at(3);

    if (parts.length !== 5 || index === undefined) {
      return failInspection('Unsupported optional property access.');
    }

    const key = context.optional(index);

    return indexedValue(value, key, context.language);
  }

  if (
    !['.', '?.'].includes(context.text(separator)) ||
    property.name !== 'PropertyName' ||
    parts.length !== 3
  ) {
    return failInspection('Unsupported property access.');
  }

  return context.property(value, context.text(property));
};

export { accessMember };
