import type { SyntaxNode } from '@lezer/common';

import { data, requireData } from './data';
import {
  possibleItem,
  opaqueView,
  containersOf,
  rememberInsertions,
} from './evaluation/references';
import { children, failInspection, stringLiteral } from './syntax';
import type { Value } from './types';

interface ObjectContext {
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly text: (node: SyntaxNode) => string;
  readonly entries: Map<string, Value>;
  readonly extra?: Value[];
}

const computedProperty = (fields: readonly SyntaxNode[], context: ObjectContext): boolean => {
  const [, key, close, separator, value] = fields;

  if (
    key === undefined ||
    close?.name !== ']' ||
    separator?.name !== ':' ||
    value === undefined ||
    fields.length !== 5
  ) {
    return failInspection('Incomplete computed property.');
  }

  const computed = context.evaluate(key);
  requireData([computed]);
  const item = context.evaluate(value);

  if (computed.kind === 'string' || computed.kind === 'number') {
    if (computed.value === '__proto__') {
      return failInspection('Prototype mutation requires inspection.');
    }

    context.entries.set(String(computed.value), item);

    return false;
  }

  requireData([item]);
  context.extra?.push(item);

  return true;
};

const spreadObject = (target: Map<string, Value>, source: Value): boolean => {
  requireData([source]);

  if (
    source.kind !== 'object' ||
    source.opaque === true ||
    source.entries.size + target.size > 128
  ) {
    return false;
  }

  for (const [key, val] of source.entries) {
    target.set(key, val);
  }

  return true;
};

const spreadProperty = (context: ObjectContext, expression: SyntaxNode): boolean => {
  const source = context.evaluate(expression);

  if (spreadObject(context.entries, source)) {
    return false;
  }

  context.extra?.push(possibleItem(source));

  return true;
};

const objectProperty = (property: SyntaxNode, context: ObjectContext): boolean => {
  const fields = children(property);
  const [key, separator, value] = fields;

  if (key?.name === 'Spread' && separator !== undefined && fields.length === 2) {
    return spreadProperty(context, separator);
  }

  if (key?.name === '[') {
    return computedProperty(fields, context);
  }

  if (fields.length === 1 && key?.name === 'PropertyDefinition') {
    context.entries.set(context.text(key), context.evaluate(key));

    return false;
  }

  if (
    property.name !== 'Property' ||
    key === undefined ||
    !['PropertyDefinition', 'String', 'Number'].includes(key.name) ||
    separator?.name !== ':' ||
    value === undefined ||
    fields.length !== 3
  ) {
    return failInspection('Accessors and executable object properties require inspection.');
  }

  const name = key.name === 'String' ? stringLiteral(context.text(key)) : context.text(key);

  if (name === '__proto__') {
    return failInspection('Prototype mutation requires inspection.');
  }

  context.entries.set(name, context.evaluate(value));

  return false;
};

// Computed fields and unknown spreads destroy key precision but do not
// clone the nested objects. A mutation through the copy still reaches them.
const opaqueRecord = (entries: Map<string, Value>, extra: readonly Value[]): Value => {
  const fields = [...entries.values(), ...extra];
  requireData(fields);

  if (!fields.some((value) => containersOf(value).length > 0)) {
    return data;
  }

  const result: Value = { kind: 'object', entries, opaque: true };
  rememberInsertions(result, extra);

  return result;
};

const objectValue = (
  node: SyntaxNode,
  evaluate: (node: SyntaxNode) => Value,
  text: (node: SyntaxNode) => string,
): Value => {
  const entries = new Map<string, Value>();
  let spread = false;
  const extra: Value[] = [];

  for (const property of children(node).filter((part) => !['{', '}', ','].includes(part.name))) {
    const opaque = objectProperty(property, { evaluate, text, entries, extra });
    spread ||= opaque;
  }

  if (spread) {
    return opaqueRecord(entries, extra);
  }

  return { kind: 'object', entries };
};

const dictionaryValue = (node: SyntaxNode, evaluate: (node: SyntaxNode) => Value): Value => {
  const parts = children(node).filter((part) => !['{', '}', ','].includes(part.name));
  const entries = new Map<string, Value>();
  const computed: Value[] = [];

  for (let index = 0; index < parts.length;) {
    const first = parts[index];

    if (first?.name === '**') {
      const spreadTarget = parts[index + 1];

      if (spreadTarget === undefined) {
        return failInspection('Unsupported dictionary entry.');
      }

      const value = evaluate(spreadTarget);

      if (!spreadObject(entries, value)) {
        computed.push(possibleItem(value));
      }

      index += 2;
    } else {
      const [keyNode, separator, valueNode] = parts.slice(index, index + 3);

      if (keyNode === undefined || separator?.name !== ':' || valueNode === undefined) {
        return failInspection('Unsupported dictionary entry.');
      }

      const key = evaluate(keyNode);

      if (key.kind === 'string') {
        entries.set(key.value, evaluate(valueNode));
      } else {
        // A key computed from inert data cannot be looked up by name. The dictionary then only
        // holds inert data, so nothing in it can later authorize a path.
        requireData([key]);
        computed.push(evaluate(valueNode));
      }

      index += 3;
    }
  }

  if (computed.length > 0) {
    return opaqueRecord(entries, computed);
  }

  return { kind: 'object', entries };
};

const formatValue = (node: SyntaxNode, evaluate: (node: SyntaxNode) => Value): Value => {
  for (const replacement of children(node).filter((part) => part.name !== 'Escape')) {
    if (replacement.name !== 'FormatReplacement') {
      return failInspection('Unsupported formatted string component.');
    }

    const fields = children(replacement).filter((part) => !['{', '}'].includes(part.name));

    if (fields[0] === undefined) {
      return failInspection('Format conversions and specifications require review.');
    }

    requireData([evaluate(fields[0])]);

    for (const spec of fields.slice(1)) {
      if (
        spec.name !== 'FormatSpec' &&
        spec.name !== 'FormatConversion' &&
        spec.name !== 'FormatSelfDoc'
      ) {
        return failInspection('Unsupported format specifier.');
      }

      for (const nested of children(spec).filter((part) => part.name === 'FormatReplacement')) {
        for (const expression of children(nested).filter(
          (part) => !['{', '}'].includes(part.name),
        )) {
          requireData([evaluate(expression)]);
        }
      }
    }
  }

  return { kind: 'text' };
};

const arrayValue = (node: SyntaxNode, evaluate: (node: SyntaxNode) => Value): Value => {
  return sequenceValue(children(node), evaluate, node.name === 'SetExpression');
};

const sequenceValue = (
  nodes: readonly SyntaxNode[],
  evaluate: (node: SyntaxNode) => Value,
  isSet = false,
): Value => {
  const parts = nodes.filter((part) => !['[', ']', '(', ')', '{', '}', ','].includes(part.name));

  const items: Value[] = [];

  // Array holes shift every following positional binding. Do not compress them away.
  let opaque = nodes.some(
    (part, index) => part.name === ',' && ['[', ','].includes(nodes[index - 1]?.name ?? ''),
  );

  let unordered = isSet;

  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index];

    if (part === undefined) {
      return failInspection('Missing array element.');
    }

    if (['Spread', '*'].includes(part.name)) {
      const next = parts[index + 1];

      if (next === undefined) {
        return failInspection('Missing spread operand.');
      }

      const operand = evaluate(next);
      const value = operand.kind === 'builtin' ? (operand.collection ?? operand) : operand;

      if (value.kind === 'list' && value.opaque !== true) {
        unordered ||= value.unordered === true;

        if (items.length + value.items.length > 4096) {
          return failInspection('Expanded sequence exceeds the value inspection budget.');
        }

        items.push(...value.items);
      } else {
        requireData([value]);
        items.push(possibleItem(value));
        opaque = true;
      }

      index += 1;
    } else {
      items.push(evaluate(part));
    }
  }

  if (opaque) {
    requireData(items);

    return opaqueView(data, items);
  }

  return unordered ? { kind: 'list', items, unordered: true } : { kind: 'list', items };
};

export {
  sequenceValue,
  arrayValue,
  objectValue,
  objectProperty,
  spreadObject,
  dictionaryValue,
  formatValue,
};
