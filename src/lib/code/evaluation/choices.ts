import { isData, requireData, text } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { pythonJoin, textValue, unknown } from '../values';
import { joinedData } from './references';

type Closure = Extract<Value, { kind: 'closure' }>;

type FileValue = Extract<Value, { kind: 'file' }>;

const LIMIT = 16;

const boundedStrings = (items: readonly string[]): Value => {
  const values = [...new Set(items)];
  const [only] = values;

  if (values.length === 1 && only !== undefined) {
    return textValue(only);
  }

  if (
    values.length === 0 ||
    values.length > LIMIT ||
    values.reduce((total, item) => total + item.length, 0) > 65_536
  ) {
    return text;
  }

  return { kind: 'string-set', values };
};

const possibleStrings = (value: Value): readonly string[] | null => {
  if (value.kind === 'string') {
    return [value.value];
  }

  return value.kind === 'string-set' ? value.values : null;
};

const collate = (values: readonly Value[]): Value | null => {
  const strings: string[] = [];
  const paths: string[] = [];
  const files: FileValue[] = [];
  const functions: Closure[] = [];
  let kind = '';

  for (const value of values) {
    const family = value.kind.replace(/-set$/u, '');

    if (kind !== '' && family !== kind) {
      return null;
    }

    kind = family;

    if (value.kind === 'string') {
      strings.push(value.value);
    } else if (value.kind === 'string-set') {
      strings.push(...value.values);
    } else if (value.kind === 'path') {
      paths.push(value.path);
    } else if (value.kind === 'path-set') {
      paths.push(...value.paths);
    } else if (value.kind === 'file') {
      files.push(value);
    } else if (value.kind === 'file-set') {
      files.push(...value.files);
    } else if (value.kind === 'closure') {
      functions.push(value);
    } else if (value.kind === 'closure-set') {
      functions.push(...value.functions);
    } else {
      return null;
    }
  }

  if (strings.length > 0) {
    return boundedStrings(strings);
  }

  if (paths.length > 0 && paths.length <= 128) {
    return { kind: 'path-set', paths: [...new Set(paths)] };
  }

  if (files.length > 0 && files.length <= LIMIT) {
    return { kind: 'file-set', files };
  }

  if (functions.length > 0 && functions.length <= 8) {
    return { kind: 'closure-set', functions: [...new Set(functions)] };
  }

  return null;
};

const joinValues = (values: readonly Value[]): Value => {
  const [first] = values;

  if (first !== undefined && values.every((value) => value === first)) {
    return first;
  }

  if (
    first?.kind === 'builtin' &&
    first.collection === undefined &&
    values.every(
      (value) =>
        value.kind === 'builtin' && value.collection === undefined && value.name === first.name,
    )
  ) {
    return first;
  }

  if (
    first !== undefined &&
    [
      'string',
      'string-set',
      'path',
      'path-set',
      'file',
      'file-set',
      'closure',
      'closure-set',
    ].includes(first.kind)
  ) {
    const joined = collate(values);

    if (joined !== null) {
      return joined;
    }
  }

  if (
    values.length > 0 &&
    values.every((value) => ['text', 'string', 'string-set'].includes(value.kind))
  ) {
    return text;
  }

  return values.every((value) => isData(value)) ? joinedData(values) : unknown;
};

const product = (
  left: readonly string[],
  right: readonly string[],
  combine: (a: string, b: string) => string,
): readonly string[] => {
  if (left.length * right.length > LIMIT) {
    return failInspection('Too many combinations of literal values.');
  }

  const results: string[] = [];
  let size = 0;

  for (const a of left) {
    for (const b of right) {
      const item = combine(a, b);
      size += item.length;

      if (size > 65_536) {
        return failInspection('Resolved alternatives exceed the value budget.');
      }

      results.push(item);
    }
  }

  return results;
};

const pathsOf = (value: Value): readonly string[] | null => {
  if (value.kind === 'path') {
    return [value.path];
  }

  return value.kind === 'path-set' ? value.paths : possibleStrings(value);
};

const combinedChoice = (left: Value, op: string, right: Value): Value | null => {
  if (['||', '&&', '??', 'or', 'and'].includes(op)) {
    requireData([left, right]);

    return joinValues([left, right]);
  }

  if (op === '+' && (left.kind === 'string-set' || right.kind === 'string-set')) {
    const a = possibleStrings(left);
    const b = possibleStrings(right);

    return a !== null && b !== null ? boundedStrings(product(a, b, (x, y) => x + y)) : null;
  }

  if (
    op === '/' &&
    (left.kind === 'path-set' ||
      (left.kind === 'path' && (right.kind === 'string-set' || right.kind === 'path-set')))
  ) {
    const a = pathsOf(left);
    const b = pathsOf(right);

    if (a === null || b === null) {
      return failInspection('Unsupported path alternatives.');
    }

    return { kind: 'path-set', paths: product(a, b, (x, y) => pythonJoin([x, y])) };
  }

  return null;
};

// Keep the ordinary single-string case allocation-free until a branch is encountered.
// Unresolved fields lose precision, but the caller still visits every later expression.
class Interpolation {
  #prefixes: readonly string[] | undefined;
  #suffix = '';
  #exact = true;

  append(chunk: string, field: string | readonly string[] | null): void {
    if (field === null || !this.#exact) {
      this.#exact = false;

      return;
    }

    this.#suffix += chunk;

    if (typeof field === 'string') {
      this.#suffix += field;
      this.#exact = this.#suffix.length <= 65_536;

      return;
    }

    this.#prefixes = product(this.#prefixes ?? [''], field, (a, b) => a + this.#suffix + b);
    this.#suffix = '';
  }

  finish(tail: string): Value {
    if (!this.#exact) {
      return text;
    }

    const suffix = this.#suffix + tail;

    return this.#prefixes === undefined
      ? textValue(suffix)
      : boundedStrings(product(this.#prefixes, [suffix], (a, b) => a + b));
  }
}

export { Interpolation, boundedStrings, combinedChoice, joinValues, possibleStrings, product };
