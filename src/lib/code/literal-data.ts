import type { SyntaxNode } from '@lezer/common';
import { Schema } from 'effect';

import { data, isData, requireData, text } from './data';
import { Interpolation } from './evaluation/choices';
import { opaqueView, possibleItem, containersOf } from './evaluation/references';
import { children, decodeEscapes, failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { guardIteration, textValue } from './values';

// Preserve paths only when the language's conversion is exact. In particular,
// never deserialize runtime file contents or coerce arbitrary objects to strings.
const decodeJson = Schema.decodeSync(Schema.fromJsonString(Schema.Json));
const jsonArray = (item: Schema.Json): item is Schema.JsonArray => Array.isArray(item);

const literalJson = (source: string): Value => {
  let remaining = 2048;

  const convertObject = (entries: readonly [string, Schema.Json][], depth: number): Value => {
    if (
      entries.length > 0 &&
      entries.length <= 128 &&
      !entries.some(([key]) => key === '__proto__')
    ) {
      return {
        kind: 'object',
        entries: new Map(entries.map(([key, value]) => [key, convert(value, depth + 1)])),
      };
    }

    return data;
  };

  const convert = (item: Schema.Json, depth: number): Value => {
    remaining -= 1;

    if (remaining < 0 || depth > 32) {
      return data;
    }

    if (typeof item === 'string') {
      return textValue(item);
    }

    if (jsonArray(item)) {
      if (item.length === 0 || item.length > 128) {
        return data;
      }

      return { kind: 'list', items: item.map((entry) => convert(entry, depth + 1)) };
    }

    return item !== null && typeof item === 'object'
      ? convertObject(Object.entries(item), depth)
      : data;
  };

  try {
    return convert(decodeJson(source), 0);
  } catch {
    return data;
  }
};

const literalSplit = (source: string, args: readonly Value[], language: CodeLanguage): Value => {
  const [separator] = args;
  let pieces: string[];

  if (args.length === 0 && language === 'python' && /^[\t\n\r\f\v -~]*$/u.test(source)) {
    pieces = source.split(/\s+/u).filter(Boolean);
  } else if (args.length === 1 && separator?.kind === 'string' && separator.value !== '') {
    pieces = source.split(separator.value);
  } else {
    return data;
  }

  return pieces.length <= 128
    ? { kind: 'list', items: pieces.map((piece) => textValue(piece)) }
    : data;
};

const literalSum = (a: Value, b: Value, language: CodeLanguage): Value | null => {
  if (a.kind === 'string' && b.kind === 'string') {
    return textValue(a.value + b.value);
  }

  if (language !== 'python') {
    if (a.kind === 'string' && b.kind === 'number') {
      return textValue(a.value + String(b.value));
    }

    if (a.kind === 'number' && b.kind === 'string') {
      return textValue(String(a.value) + b.value);
    }
  }

  if (
    language !== 'python' ||
    a.kind !== 'list' ||
    b.kind !== 'list' ||
    a.opaque === true ||
    b.opaque === true
  ) {
    return null;
  }

  requireData([a, b]);

  if (a.items.length + b.items.length > 128) {
    return opaqueView(a, [possibleItem(b)]);
  }

  return {
    kind: 'list',
    items: [...a.items, ...b.items],
    ...((a.unordered === true || b.unordered === true) && { unordered: true }),
  };
};

const literalSlice = (value: Value, start: Value | undefined, end: Value | undefined): Value => {
  if (
    (start !== undefined && (start.kind !== 'number' || !Number.isSafeInteger(start.value))) ||
    (end !== undefined && (end.kind !== 'number' || !Number.isSafeInteger(end.value)))
  ) {
    return opaqueView(value);
  }

  if (value.kind === 'string') {
    return textValue(Array.from(value.value).slice(start?.value, end?.value).join(''));
  }

  if (value.kind !== 'list' || value.opaque === true || value.unordered === true) {
    return value.kind === 'text' ? text : opaqueView(value);
  }

  return { kind: 'list', items: value.items.slice(start?.value, end?.value) };
};

const templateChunk = (value: string, raw: boolean): string => {
  const chunk = value.replaceAll(/\r\n?/gu, '\n');

  return raw ? chunk : decodeEscapes(chunk, 'javascript');
};

const templateField = (field: Value | undefined): string | readonly string[] | null => {
  if (field?.kind === 'string-set') {
    return field.values;
  }

  return field?.kind === 'string' || field?.kind === 'number' || field?.kind === 'boolean'
    ? String(field.value)
    : null;
};

const templateValue = (
  node: SyntaxNode,
  source: string,
  evaluate: (part: SyntaxNode) => Value,
  raw = false,
): Value => {
  let cursor = node.from + 1;
  const result = new Interpolation();

  for (const part of children(node).filter((field) => field.name !== 'Escape')) {
    if (part.name !== 'Interpolation') {
      return failInspection('Unsupported template component.');
    }

    const fields = children(part).filter(
      (field) => !['InterpolationStart', 'InterpolationEnd'].includes(field.name),
    );

    const values = fields.map((field) => evaluate(field));
    requireData(values);
    const [value] = values;

    const rendered = fields.length === 1 ? templateField(value) : null;
    result.append(templateChunk(source.slice(cursor, part.from), raw), rendered);
    cursor = part.to;
  }

  return result.finish(templateChunk(source.slice(cursor, node.to - 1), raw));
};

const taggedValue = (
  node: SyntaxNode,
  source: string,
  evaluate: (part: SyntaxNode) => Value,
): Value => {
  const parts = children(node);
  const [target, template] = parts;

  if (target === undefined || template?.name !== 'TemplateString' || parts.length !== 2) {
    return failInspection('Unsupported tagged template.');
  }

  const tag = evaluate(target);

  if (tag.kind !== 'symbol' || tag.name !== 'String.raw') {
    return failInspection('A template tag may execute uninspected code.');
  }

  return templateValue(template, source, evaluate, true);
};

const objectSequence = (name: string, value: Value): Value => {
  if (value.kind !== 'object' || value.opaque === true || value.entries.size > 128) {
    requireData([value]);

    const item = possibleItem(value);

    if (name === 'Object.keys' || containersOf(item).length === 0) {
      return data;
    }

    const member: Value = name === 'Object.entries' ? { kind: 'list', items: [text, item] } : item;

    return opaqueView(data, [member]);
  }

  // Enumeration never calls a function-valued field. Keep its identity
  // so each loop invocation still goes through the closure inspector.
  for (const field of value.entries.values()) {
    if (field.kind !== 'closure' && field.kind !== 'closure-set' && !isData(field)) {
      return failInspection('Only inert data and inspected functions can be enumerated.');
    }
  }

  // ECMAScript enumerates integer keys first, even when they were declared last.
  const entries = Object.entries(Object.fromEntries(value.entries));

  const items = entries.map(([key, item]): Value => {
    if (name === 'Object.keys') {
      return textValue(key);
    }

    return name === 'Object.values' ? item : { kind: 'list', items: [textValue(key), item] };
  });

  return { kind: 'list', items };
};

// An uncertain row cannot prove any position. Retain the extra tuple
// layer so a write through a pair still invalidates a shared inner value.
const unknownPairs = (args: readonly Value[]): Value => {
  const items = args.map((source) => {
    for (const container of containersOf(source)) {
      guardIteration(container);
    }

    return possibleItem(source);
  });

  return items.some((item) => containersOf(item).length > 0)
    ? opaqueView(data, [{ kind: 'list', items }])
    : data;
};

// The index of an iterator can depend on a supplied start or on prior
// consumption. Retain the paired value, without using that index as a path.
const indexedSequence = (input: Value): Value => {
  requireData([input]);

  if (input.kind !== 'list' || input.opaque === true || input.items.length > 128) {
    return unknownPairs([data, input]);
  }

  guardIteration(input);

  return {
    kind: 'list',
    unordered: true,
    items: input.items.map((item): Value => ({ kind: 'list', items: [data, item] })),
  };
};

const zippedSequence = (args: readonly Value[]): Value => {
  if (
    args.length === 0 ||
    args.length > 32 ||
    !args.every(
      (item): item is Extract<Value, { kind: 'list' }> =>
        item.kind === 'list' &&
        item.opaque !== true &&
        item.unordered !== true &&
        item.items.length <= 128,
    )
  ) {
    return unknownPairs(args);
  }

  for (const item of args) {
    guardIteration(item);
  }

  const length = Math.min(...args.map((item) => item.items.length));

  const items = Array.from({ length }, (_, index): Value => ({
    kind: 'list',
    items: args.map((item) => item.items[index] ?? data),
  }));

  return { kind: 'list', unordered: true, items };
};

export {
  indexedSequence,
  zippedSequence,
  literalJson,
  literalSlice,
  literalSum,
  literalSplit,
  objectSequence,
  taggedValue,
  templateValue,
};
