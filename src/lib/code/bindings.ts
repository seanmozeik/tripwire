import type { SyntaxNode } from '@lezer/common';

import { data, requireData } from './data';
import { joinedData, opaqueView } from './evaluation/references';
import { indexedValue, namedMember } from './members';
import { children, failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';

interface BindingContext {
  readonly language: CodeLanguage;
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly set: (name: string, value: Value) => void;
}

const bindingItem = (value: Value, position: number): Value => {
  if (value.kind === 'list' && value.opaque !== true && value.unordered !== true) {
    const item = value.items[position];

    if (item?.kind === 'closure' || item?.kind === 'closure-set') {
      return item;
    }
  }

  return indexedValue(value, { kind: 'number', value: position });
};

const bindArrayPattern = (node: SyntaxNode, value: Value, context: BindingContext): void => {
  const parts = children(node).slice(1, -1);
  let position = 0;

  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];

    if (part?.name === ',') {
      position += 1;
    } else if (part !== undefined) {
      if (part.name === 'Spread') {
        const target = parts[index + 1];

        if (target === undefined) {
          return failInspection('Missing rest binding.');
        }

        requireData([value]);
        bindPattern(
          target,
          value.kind === 'list' && value.opaque !== true && value.unordered !== true
            ? { kind: 'list', items: value.items.slice(position) }
            : opaqueView(value),
          context,
        );

        return;
      }

      let item = bindingItem(value, position);

      if (parts[index + 1]?.name === 'Equals') {
        const fallback = parts[index + 2];

        if (fallback === undefined) {
          return failInspection('Missing binding default.');
        }

        const alternative = context.evaluate(fallback);
        requireData([item, alternative]);
        item = joinedData([data, item, alternative]);
        index += 2;
      }

      bindPattern(part, item, context);
    }
  }
};

const bindPattern = (node: SyntaxNode, value: Value, context: BindingContext): void => {
  if (['VariableName', 'VariableDefinition', 'PropertyName'].includes(node.name)) {
    context.set(context.text(node), value);

    return;
  }

  if (node.name === 'ArrayPattern') {
    bindArrayPattern(node, value, context);

    return;
  }

  if (node.name === 'ObjectPattern') {
    for (const property of children(node).filter((part) => !['{', '}', ','].includes(part.name))) {
      const parts = children(property);
      const [key, separator, target] = parts;

      if (key === undefined || !['PropertyName', 'VariableDefinition'].includes(key.name)) {
        return failInspection('Computed binding requires a literal key.');
      }

      const member = namedMember(value, context.text(key), context.language);

      if (separator === undefined) {
        bindPattern(key, member, context);
      } else if (parts.length === 3 && separator.name === ':' && target !== undefined) {
        bindPattern(target, member, context);
      } else {
        return failInspection('Object binding defaults require inspection.');
      }
    }

    return;
  }

  return failInspection('Unsupported binding pattern.');
};

export { bindPattern };
