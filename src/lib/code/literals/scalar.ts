import type { CallArguments } from '../arguments';
import { data, requireData, text } from '../data';
import { literalSlice } from '../literal-data';
import { dictionaryCall, nextValue, selectedElement } from '../python/collections';
import { iterableCall } from '../python/iterables';
import type { CodeLanguage, Value } from '../types';
import { textValue } from '../values';
import { pythonRange, sizeOf } from './indices';
import { replacement } from './replace';

const literalNumber = (source: string): Value => {
  // Python and JavaScript disagree on some floats, leading zeroes and very large integers.
  // Preserve only integers whose decimal rendering and indexing are exact in both languages.
  if (!/^(?:0|[1-9](?:_?\d)*|0[xX][\da-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+)$/u.test(source)) {
    return data;
  }

  const value = Number(source.replaceAll('_', ''));

  return Number.isSafeInteger(value) ? { kind: 'number', value } : data;
};

const scalarText = (value: Value | undefined): string | null => {
  if (value?.kind === 'string' || value?.kind === 'number') {
    return String(value.value);
  }

  return value?.kind === 'path' ? value.path : null;
};

const literalConversion = (name: string, call: CallArguments): Value | null => {
  const sequence = iterableCall(name, call);

  if (sequence !== null) {
    return sequence;
  }

  if (name === 'dict' || name === 'dict.fromkeys') {
    return dictionaryCall(name, call);
  }

  if (name === 'min' || name === 'max') {
    return selectedElement(name, call);
  }

  if (call.keywords.size > 0) {
    return null;
  }

  const { positional: args } = call;
  const [input] = args;

  if (name === 'next') {
    return nextValue(args);
  }

  if (name === 'range') {
    return pythonRange(args);
  }

  if (args.length !== 1 || input === undefined) {
    return null;
  }

  if (name === 'len') {
    return sizeOf(input, true);
  }

  if (name === 'str' || name === 'String') {
    const result = scalarText(input);

    return result === null ? null : textValue(result);
  }

  if (
    (name === 'int' || name === 'Number') &&
    input.kind === 'string' &&
    /^[+-]?\d+$/u.test(input.value)
  ) {
    const value = Number(input.value);

    return Number.isSafeInteger(value) ? { kind: 'number', value } : data;
  }

  return null;
};

const joined = (items: Value | undefined, separator: string, python: boolean): Value | null => {
  if (
    items?.kind !== 'list' ||
    items.unordered === true ||
    items.opaque === true ||
    items.items.length > 128
  ) {
    return null;
  }

  const pieces: string[] = [];
  let length = 0;

  for (const item of items.items) {
    if (item.kind !== 'string' && (python || item.kind !== 'number')) {
      return null;
    }

    const part = String(item.value);
    length += part.length + (pieces.length === 0 ? 0 : separator.length);

    if (length > 65_536) {
      return text;
    }

    pieces.push(part);
  }

  return textValue(pieces.join(separator));
};

const asciiCase = (source: string, name: string, python: boolean): Value | null => {
  if (!/^[\u0020-\u007E\n\t\r]*$/u.test(source)) {
    return null;
  }

  if (name === (python ? 'lower' : 'toLowerCase')) {
    return textValue(source.toLowerCase());
  }

  if (name === (python ? 'upper' : 'toUpperCase')) {
    return textValue(source.toUpperCase());
  }

  if (name === (python ? 'strip' : 'trim')) {
    return textValue(source.trim());
  }

  if (name === (python ? 'lstrip' : 'trimStart')) {
    return textValue(source.trimStart());
  }

  if (name === (python ? 'rstrip' : 'trimEnd')) {
    return textValue(source.trimEnd());
  }

  return null;
};

const jsSlice = (source: string, name: string, args: readonly Value[]): Value | null => {
  if (args.length > 2 || !args.every((arg) => arg.kind === 'number')) {
    return null;
  }

  const start = args[0]?.value ?? 0;
  const end = args[1]?.value ?? source.length;

  if (name === 'slice') {
    return textValue(source.slice(start, end));
  }

  const a = Math.max(0, start);
  const b = Math.max(0, end);

  return textValue(source.slice(Math.min(a, b), Math.max(a, b)));
};

const textPredicate = (
  source: string,
  name: string,
  operand: string,
  python: boolean,
): Value | null => {
  if (name === (python ? 'startswith' : 'startsWith')) {
    return { kind: 'boolean', value: source.startsWith(operand) };
  }

  if (name === (python ? 'endswith' : 'endsWith')) {
    return { kind: 'boolean', value: source.endsWith(operand) };
  }

  return !python && name === 'includes'
    ? { kind: 'boolean', value: source.includes(operand) }
    : null;
};

const affixMethod = (
  source: string,
  name: string,
  operand: string,
  python: boolean,
): Value | null => {
  if (python && name === 'removeprefix') {
    return textValue(source.startsWith(operand) ? source.slice(operand.length) : source);
  }

  if (python && name === 'removesuffix') {
    return textValue(
      operand !== '' && source.endsWith(operand) ? source.slice(0, -operand.length) : source,
    );
  }

  return textPredicate(source, name, operand, python);
};

const singleTextMethod = (
  source: string,
  name: string,
  args: readonly Value[],
  python: boolean,
): Value | null => {
  const [first] = args;

  if (!python && (name === 'slice' || name === 'substring')) {
    return jsSlice(source, name, args);
  }

  if (python && name === 'join' && args.length === 1) {
    return joined(first, source, true);
  }

  if (args.length === 1 && first?.kind === 'string') {
    return affixMethod(source, name, first.value, python);
  }

  if (name === 'replace' || (!python && name === 'replaceAll')) {
    return replacement(source, name, args, python);
  }

  return args.length === 0 ? asciiCase(source, name, python) : null;
};

const arrayMethod = (receiver: Value, name: string, args: readonly Value[]): Value | null => {
  if (
    receiver.kind !== 'list' ||
    receiver.opaque === true ||
    receiver.unordered === true ||
    !['at', 'slice', 'join'].includes(name)
  ) {
    return null;
  }

  const [first, second] = args;
  requireData([receiver, ...args]);

  if (name === 'at' && first?.kind === 'number' && args.length === 1) {
    return receiver.items.at(first.value) ?? data;
  }

  if (name === 'slice' && args.length <= 2) {
    return literalSlice(receiver, first, second);
  }

  if (name === 'join' && (args.length === 0 || (args.length === 1 && first?.kind === 'string'))) {
    return joined(receiver, first?.kind === 'string' ? first.value : ',', false);
  }

  return null;
};

const exactMethod = (
  fn: Extract<Value, { kind: 'method' }>,
  input: CallArguments,
  language: CodeLanguage,
): Value | null => {
  const { name, receiver } = fn;
  const { positional: args } = input;
  const [first, second] = args;
  const python = language === 'python';

  if (input.keywords.size !== 0) {
    return null;
  }

  if (receiver.kind === 'string') {
    return singleTextMethod(receiver.value, name, args, python);
  }

  if (
    python &&
    receiver.kind === 'object' &&
    receiver.opaque !== true &&
    name === 'get' &&
    first?.kind === 'string' &&
    args.length <= 2
  ) {
    requireData([receiver, ...args]);

    return receiver.entries.get(first.value) ?? second ?? data;
  }

  return python ? null : arrayMethod(receiver, name, args);
};

export { exactMethod, literalConversion, literalNumber, scalarText };
