import path from 'node:path';

import { builtinProperty, dataProperties, environmentName } from './builtins';
import { data, isData, requireData, text } from './data';
import { callableSequence } from './evaluation/callback-flow';
import { joinValues } from './evaluation/choices';
import { possibleItem } from './evaluation/references';
import { entryMember } from './filesystem/directory-entries';
import { sizeOf } from './literals/indices';
import { failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { symbol } from './values';

const indexedValue = (value: Value, key: Value, language: CodeLanguage = 'javascript'): Value => {
  if (value.kind === 'environment') {
    environmentName(key);
  }

  if (value.kind === 'builtin' && ['python-match', 'python-bytes-match'].includes(value.name)) {
    if (!isData(key)) {
      return failInspection('Index has uninspected effects.');
    }

    return value.name === 'python-bytes-match' ? { kind: 'bytes' } : text;
  }

  if (value.kind === 'data' && value.containers !== undefined) {
    const values = value.containers.map((element) => indexedData(element, key, language));

    if (value.incomplete === true) {
      values.push(data);
    }

    return joinValues(values);
  }

  return value.kind === 'symbol' && value.name === 'os.environ'
    ? environmentValue(key)
    : indexedData(value, key, language);
};

// A literal, non-credential name reads one environment value as unknown text.
const environmentValue = (key: Value): Value => {
  environmentName(key);

  return text;
};

const unorderedItem = (source: Extract<Value, { kind: 'list' }>): Value => {
  if (source.items.length > 0 && source.items.every((item) => item.kind === 'path')) {
    return { kind: 'path-set', paths: source.items.map((item) => item.path) };
  }

  if (
    source.items.length > 0 &&
    source.items.length <= 16 &&
    source.items.every((item) => item.kind === 'string')
  ) {
    return joinValues(source.items);
  }

  return possibleItem(source);
};

const listItem = (value: Extract<Value, { kind: 'list' }>, index: number): Value => {
  if (value.opaque === true) {
    return possibleItem(value);
  }

  if (value.unordered === true) {
    return unorderedItem(value);
  }

  const result = value.items[index] ?? data;

  return isData(result) ? result : failInspection('Computed access cannot select a callable.');
};

const indexedData = (value: Value, key: Value, language: CodeLanguage): Value => {
  if (
    key.kind === 'string' &&
    (key.value.startsWith('_') || ['constructor', 'prototype'].includes(key.value))
  ) {
    return failInspection('Runtime reflection is not inspected.');
  }

  if (!isData(key)) {
    return failInspection('Index has uninspected effects.');
  }

  if (value.kind === 'sequence') {
    return isData(value.item)
      ? value.item
      : failInspection('Computed access cannot select a callable.');
  }

  if (value.kind === 'text' || value.kind === 'string' || value.kind === 'string-set') {
    return text;
  }

  if (value.kind === 'data' || value.kind === 'counter' || value.kind === 'environment') {
    return data;
  }

  return indexedContainer(value, key, language);
};

const indexedContainer = (value: Value, key: Value, language: CodeLanguage): Value => {
  if (value.kind === 'list' && key.kind === 'number') {
    const index =
      language === 'python' && key.value < 0 ? value.items.length + key.value : key.value;

    return listItem(value, index);
  }

  if (value.kind === 'object' && value.opaque === true) {
    requireData([value]);

    return possibleItem(value);
  }

  if (value.kind === 'object' && key.kind === 'string') {
    const result = value.entries.get(key.value) ?? data;

    return isData(result) ? result : failInspection('Computed access cannot select a callable.');
  }

  if ((value.kind === 'list' || value.kind === 'object') && isData(value)) {
    // A missing key remains possible. Preserve the references that a write
    // through this dynamic index could mutate, without claiming a known path.
    return possibleItem(value);
  }

  return failInspection('Computed property access is not inspected.');
};

const instanceMember = (value: Value, member: string): Value | null => {
  if (
    ['path', 'path-set', 'opaque-path'].includes(value.kind) &&
    (member === 'parts' || member === 'suffixes')
  ) {
    return { kind: 'sequence', item: text };
  }

  if (value.kind === 'path-set') {
    if (member === 'parent') {
      return { kind: 'path-set', paths: value.paths.map((target) => path.posix.dirname(target)) };
    }

    return ['name', 'stem', 'suffix', 'anchor', 'root', 'drive'].includes(member)
      ? text
      : { kind: 'method', receiver: value, name: member };
  }

  if (value.kind === 'opaque-path') {
    if (member === 'parent') {
      return value;
    }

    if (['name', 'suffix', 'stem', 'anchor', 'root'].includes(member)) {
      return text;
    }

    return { kind: 'method', receiver: value, name: member };
  }

  if (value.kind === 'instance') {
    if (value.contract?.entries.has(member) === true) {
      return { kind: 'contract-method', name: member, receiver: value };
    }

    const method = value.methods.get(member);

    return (
      value.entries.get(member) ??
      (method === undefined ? data : { kind: 'bound-method', fn: method, receiver: value })
    );
  }

  if (value.kind === 'path' && member === 'parent') {
    return { kind: 'path', path: path.posix.dirname(value.path) };
  }

  if (value.kind === 'path' && ['name', 'suffix', 'stem'].includes(member)) {
    const parsed = path.posix.parse(value.path);

    return {
      kind: 'string',
      value: { name: parsed.base, suffix: parsed.ext, stem: parsed.name }[member] ?? parsed.name,
    };
  }

  return null;
};

const symbolMember = (value: Extract<Value, { kind: 'symbol' }>, member: string): Value => {
  const name = `${value.name}.${member}`;

  if (
    member === 'default' &&
    [
      'fs',
      'fs.promises',
      'path',
      'child_process',
      'os',
      'util',
      'crypto',
      'module',
      'process',
      'url',
      'buffer',
      'querystring',
      'assert',
    ].includes(value.name)
  ) {
    return value;
  }

  if (['buffer.Buffer', 'url.URL', 'url.URLSearchParams'].includes(name)) {
    return symbol(member);
  }

  if (name === 'module.Module' || name === 'assert.strict') {
    return value;
  }

  if (name === 'require.path' || name === 'require.main.filename') {
    return text;
  }

  if (name === 'process.env' || name === 'Bun.env') {
    return { kind: 'environment' };
  }

  return dataProperties.has(name) ? data : symbol(name);
};

const namedMember = (value: Value, member: string, language: CodeLanguage): Value => {
  if (value.kind === 'builtin' && value.name === 'python-type' && member === '__name__') {
    return text;
  }

  if (member.startsWith('_') || member === 'constructor' || member === 'prototype') {
    return failInspection('Runtime reflection is not inspected.');
  }

  const special =
    value.kind === 'directory-entry' ? entryMember(value, member) : instanceMember(value, member);

  if (special !== null) {
    return special;
  }

  if (value.kind === 'symbol') {
    return symbolMember(value, member);
  }

  if (value.kind === 'builtin') {
    return builtinProperty(value.name, member) ?? { kind: 'method', receiver: value, name: member };
  }

  if (
    value.kind === 'file-set' ||
    value.kind === 'promise' ||
    value.kind === 'path' ||
    value.kind === 'file' ||
    value.kind === 'archive' ||
    value.kind === 'hash' ||
    value.kind === 'bun-file' ||
    value.kind === 'image'
  ) {
    return { kind: 'method', receiver: value, name: member };
  }

  return selectedMember(value, member, language);
};

const selectedMember = (value: Value, member: string, language: CodeLanguage): Value => {
  if (
    value.kind === 'data' &&
    value.containers !== undefined &&
    language !== 'python' &&
    !(value.incomplete === true && ['toFixed', 'toPrecision', 'toLocaleString'].includes(member)) &&
    value.containers.every((item) => item.kind === 'object')
  ) {
    const results = value.containers.map((item) => dataMember(item, member, language));

    if (value.incomplete === true) {
      results.push(data);
    }

    return joinValues(results);
  }

  if (language !== 'python' && callableSequence(value, member)) {
    return { kind: 'method', receiver: value, name: member };
  }

  return dataMember(value, member, language);
};

// Attributes of inert stdlib values (UUID, Fraction, match objects, struct_time, stat results).
const PYTHON_DATA_PROPERTIES: ReadonlySet<string> = new Set([
  'st_size',
  'st_mtime',
  'st_mode',
  'st_ino',
  'st_dev',
  'year',
  'month',
  'day',
  'size',
  'hex',
  'int',
  'bytes',
  'urn',
  'version',
  'node',
  'fields',
  'numerator',
  'denominator',
  'real',
  'imag',
  'pattern',
  'flags',
  'groups',
  'groupindex',
  'lastindex',
  'lastgroup',
  'string',
  'tm_year',
  'tm_mon',
  'tm_mday',
  'tm_hour',
  'tm_min',
  'tm_sec',
  'tm_wday',
  'tm_yday',
  'tm_isdst',
  'args',
  'scheme',
  'netloc',
  'path',
  'query',
  'fragment',
  'hostname',
  'port',
  'username',
  'password',
  'params',
]);

const JS_DATA_METHODS = new Set([
  'map',
  'then',
  'catch',
  'finally',
  'entries',
  'at',
  'filter',
  'forEach',
  'some',
  'every',
  'find',
  'findIndex',
  'findLastIndex',
  'findLast',
  'flatMap',
  'reduce',
  'sort',
  'reverse',
  'toUpperCase',
  'toLowerCase',
  'slice',
  'concat',
  'flat',
  'indexOf',
  'lastIndexOf',
  'charAt',
  'charCodeAt',
  'codePointAt',
  'localeCompare',
  'padStart',
  'padEnd',
  'repeat',
  'trimStart',
  'trimEnd',
  'normalize',
  'toLocaleString',
  'includes',
  'startsWith',
  'endsWith',
  'join',
  'split',
  'trim',
  'replace',
  'replaceAll',
  'toString',
  'toFixed',
  'toPrecision',
  'match',
  'matchAll',
  'test',
  'search',
  'push',
  'unshift',
  'shift',
  'pop',
  'splice',
]);

const dataMember = (value: Value, member: string, language: CodeLanguage): Value => {
  if (value.kind === 'environment') {
    environmentName({ kind: 'string', value: member });

    return data;
  }

  if (
    member === 'length' &&
    language !== 'python' &&
    (value.kind === 'list' || value.kind === 'string')
  ) {
    return sizeOf(value, false);
  }

  if (member === 'length' && isData(value) && value.kind !== 'object') {
    return data;
  }

  if (value.kind === 'object' && language !== 'python') {
    if (value.opaque === true) {
      requireData([value]);

      return possibleItem(value);
    }

    return value.entries.get(member) ?? data;
  }

  if (
    isData(value) &&
    (language === 'python'
      ? PYTHON_DATA_PROPERTIES.has(member)
      : ['st_size', 'st_mtime', 'st_mode', 'year', 'month', 'day', 'size'].includes(member))
  ) {
    return data;
  }

  if (isData(value)) {
    if (value.kind === 'data' && language !== 'python' && !JS_DATA_METHODS.has(member)) {
      return possibleItem(value);
    }

    return { kind: 'method', receiver: value, name: member };
  }

  return failInspection('Unknown receiver may execute a property getter.');
};

export { indexedValue, namedMember };
