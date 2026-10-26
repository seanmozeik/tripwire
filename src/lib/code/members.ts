import path from 'node:path';

import { builtinProperty, dataProperties, environmentName } from './builtins';
import { data, isData, text } from './data';
import { failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';
import { symbol } from './values';

const indexedValue = (value: Value, key: Value): Value => {
  if (value.kind === 'environment') {
    environmentName(key);
  }

  if (value.kind === 'builtin' && ['python-match', 'python-bytes-match'].includes(value.name)) {
    if (!isData(key)) {
      return failInspection('Index has uninspected effects.');
    }

    return value.name === 'python-bytes-match' ? { kind: 'bytes' } : text;
  }

  return value.kind === 'symbol' && value.name === 'os.environ'
    ? environmentValue(key)
    : indexedData(value, key);
};

// A literal, non-credential name reads one environment value as unknown text.
const environmentValue = (key: Value): Value => {
  environmentName(key);

  return text;
};

const unorderedItem = (items: readonly Value[]): Value =>
  items.every((item) => item.kind === 'path')
    ? { kind: 'path-set', paths: items.map((item) => (item.kind === 'path' ? item.path : '')) }
    : data;

const listItem = (value: Extract<Value, { kind: 'list' }>, index: number): Value => {
  if (value.opaque === true) {
    return data;
  }

  if (value.unordered === true) {
    return unorderedItem(value.items);
  }

  const result = value.items[index] ?? data;

  return isData(result) ? result : failInspection('Computed access cannot select a callable.');
};

const indexedData = (value: Value, key: Value): Value => {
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

  if (value.kind === 'text' || value.kind === 'string') {
    return text;
  }

  if (value.kind === 'data' || value.kind === 'counter' || value.kind === 'environment') {
    return data;
  }

  if (value.kind === 'list' && key.kind === 'number') {
    return listItem(value, key.value);
  }

  if (value.kind === 'object' && key.kind === 'string') {
    const result = value.entries.get(key.value) ?? data;

    return isData(result) ? result : failInspection('Computed access cannot select a callable.');
  }

  return failInspection('Computed property access is not inspected.');
};

const instanceMember = (value: Value, member: string): Value | null => {
  if (value.kind === 'path-set') {
    if (member === 'parent') {
      return { kind: 'path-set', paths: value.paths.map((target) => path.posix.dirname(target)) };
    }

    return ['name', 'stem', 'suffix'].includes(member)
      ? text
      : { kind: 'method', receiver: value, name: member };
  }

  if (value.kind === 'opaque-path') {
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

const namedMember = (value: Value, member: string, language: CodeLanguage): Value => {
  if (value.kind === 'builtin' && value.name === 'python-type' && member === '__name__') {
    return text;
  }

  if (member.startsWith('_') || member === 'constructor' || member === 'prototype') {
    return failInspection('Runtime reflection is not inspected.');
  }

  const special = instanceMember(value, member);

  if (special !== null) {
    return special;
  }

  if (value.kind === 'symbol') {
    const name = `${value.name}.${member}`;

    if (name === 'process.env' || name === 'Bun.env') {
      return { kind: 'environment' };
    }

    return dataProperties.has(name) ? data : symbol(name);
  }

  if (value.kind === 'builtin') {
    return builtinProperty(value.name, member) ?? { kind: 'method', receiver: value, name: member };
  }

  if (
    value.kind === 'path' ||
    value.kind === 'file' ||
    value.kind === 'archive' ||
    value.kind === 'hash' ||
    value.kind === 'bun-file' ||
    value.kind === 'image'
  ) {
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

const dataMember = (value: Value, member: string, language: CodeLanguage): Value => {
  if (value.kind === 'environment') {
    environmentName({ kind: 'string', value: member });

    return data;
  }

  if (member === 'length' && isData(value)) {
    return data;
  }

  if (value.kind === 'object' && language !== 'python') {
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
    if (
      value.kind === 'data' &&
      language !== 'python' &&
      ![
        'map',
        'at',
        'filter',
        'forEach',
        'some',
        'every',
        'find',
        'flatMap',
        'reduce',
        'sort',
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
        'search',
        'push',
        'pop',
        'splice',
      ].includes(member)
    ) {
      return data;
    }

    return { kind: 'method', receiver: value, name: member };
  }

  return failInspection('Unknown receiver may execute a property getter.');
};

export { indexedValue, namedMember };
