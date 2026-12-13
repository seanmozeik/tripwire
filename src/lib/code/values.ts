import { containersOf, rememberInsertions, reachable } from './evaluation/references';
import { failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';

// Python map and os.walk observe subsequent mutations of their inputs.
// A snapshot of either cannot justify file access once that input changes.
const guardedIterations = new WeakSet<Value>();

const guardIteration = (value: Value): void => {
  guardedIterations.add(value);
};

// An already opaque input can still be iterated for data processing. Track
// writes during the loop separately from writes that happened before it.
const revisions = new WeakMap<Value, number>();

const revision = (value: Value): number => {
  let result = 0;

  for (const item of containersOf(value)) {
    result += revisions.get(item) ?? 0;
  }

  return result;
};

const checkMutation = (value: Value): void => {
  if (guardedIterations.has(value)) {
    failInspection('Mutation changes the candidates of a lazy iteration.');
  }

  revisions.set(value, (revisions.get(value) ?? 0) + 1);
};

const invalidateContainer = (value: Value, insertions: readonly Value[] = []): void => {
  // If the receiver has no stable identity, a later write through it can
  // reach every object just inserted. Do not trust their previous contents.
  if (
    insertions.length > 0 &&
    value.kind === 'data' &&
    (value.incomplete === true || value.containers === undefined)
  ) {
    for (const escaped of reachable(insertions)) {
      checkMutation(escaped);
      escaped.opaque = true;
    }
  }

  for (const target of containersOf(value)) {
    checkMutation(target);
    target.opaque = true;
    rememberInsertions(target, insertions);
  }
};

const unknown: Value = { kind: 'unknown' };
const symbol = (name: string): Value => ({ kind: 'symbol', name });

const textValue = (value: string): Value => {
  if (value.length > 65_536) {
    return failInspection('A resolved string exceeds its size limit.');
  }

  return { kind: 'string', value };
};

const valueString = (value: Value | undefined): string => {
  if (value?.kind === 'string') {
    return value.value;
  }

  if (value?.kind === 'directory-entry' && value.entryPath !== undefined) {
    return value.entryPath;
  }

  if (value?.kind === 'path') {
    return value.path;
  }

  return failInspection('An operation has an unresolved path or argument.');
};

const PYTHON_MODULES = new Set([
  'posixpath',
  'ast',
  'copy',
  'contextlib',
  'gzip',
  'bz2',
  'lzma',
  'stat',
  'pprint',
  'zlib',
  'plistlib',
  'asyncio',
  'inspect',
  'collections',
  'datetime',
  'time',
  'platform',
  'statistics',
  'textwrap',
  'shlex',
  'base64',
  'urllib',
  'urllib.parse',
  'html',
  'html.parser',
  'random',
  'string',
  'itertools',
  'functools',
  'uuid',
  'importlib',
  'importlib.util',
  'os',
  'os.path',
  'shutil',
  'pathlib',
  'subprocess',
  'json',
  'csv',
  'math',
  'sys',
  're',
  'zipfile',
  'difflib',
  'glob',
  'hashlib',
  'tomllib',
  'tempfile',
  'tarfile',
  'xml',
  'xml.etree',
  'xml.etree.ElementTree',
  'fnmatch',
  'secrets',
  'io',
  'operator',
  'struct',
  'binascii',
  'hmac',
  'decimal',
  'fractions',
  'unicodedata',
  'enum',
  'dataclasses',
  'typing',
]);

const JS_MODULES = new Set([
  'module',
  'process',
  'buffer',
  'url',
  'querystring',
  'assert',
  'assert/strict',
  'fs',
  'fs/promises',
  'path',
  'path/posix',
  'child_process',
  'crypto',
  'util',
  'os',
]);

const PYTHON_GLOBALS = [
  'eval',
  'exec',
  'callable',
  'hasattr',
  'isinstance',
  'bytes',
  'bytearray',
  'frozenset',
  'ord',
  'chr',
  'divmod',
  'pow',
  'format',
  'bin',
  'ascii',
  'iter',
  'next',
  'reversed',
  'oct',
  'hex',
  'print',
  'input',
  'dict',
  'set',
  'tuple',
  'enumerate',
  'zip',
  'range',
  'repr',
  'type',
  'len',
  'str',
  'int',
  'float',
  'abs',
  'round',
  'open',
  'sum',
  'sorted',
  'map',
  'filter',
  'list',
  'bool',
  'min',
  'max',
  'any',
  'all',
];

const JS_GLOBALS = [
  'eval',
  'BigInt',
  'Headers',
  'encodeURIComponent',
  'decodeURIComponent',
  'encodeURI',
  'decodeURI',
  'atob',
  'btoa',
  'TextDecoder',
  'TextEncoder',
  'Error',
  'TypeError',
  'setInterval',
  'setImmediate',
  'queueMicrotask',
  'setTimeout',
  'console',
  'require',
  'JSON',
  'Promise',
  'Deno',
  'Bun',
  'Math',
  'Number',
  'String',
  'Boolean',
  'Object',
  'Array',
  'Date',
  'Set',
  'Map',
  'RegExp',
  'URL',
  'URLSearchParams',
  'Buffer',
  'process',
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite',
  'Intl',
];

const defaults = new Map<CodeLanguage, ReadonlyMap<string, Value>>();

const initialBindings = (
  language: CodeLanguage,
  exceptions: ReadonlySet<string>,
): ReadonlyMap<string, Value> => {
  const cached = defaults.get(language);

  if (cached !== undefined) {
    return cached;
  }

  const bindings = new Map<string, Value>();
  const python = language === 'python';

  for (const name of python ? [...PYTHON_GLOBALS, ...exceptions] : JS_GLOBALS) {
    bindings.set(name, symbol(name));
  }

  for (const name of python ? ['Ellipsis', 'NotImplemented'] : ['undefined', 'NaN', 'Infinity']) {
    bindings.set(name, { kind: 'data' });
  }

  defaults.set(language, bindings);

  return bindings;
};

const moduleName = (name: string, language: CodeLanguage): string => {
  const normalized = language !== 'python' && name.startsWith('node:') ? name.slice(5) : name;
  const modules = language === 'python' ? PYTHON_MODULES : JS_MODULES;

  if (!modules.has(normalized)) {
    return failInspection(
      `Module ${JSON.stringify(name)} can execute code that was not inspected.`,
    );
  }

  if (normalized === 'assert/strict') {
    return 'assert';
  }

  if (normalized === 'posixpath') {
    return 'os.path';
  }

  if (normalized === 'path/posix') {
    return 'path';
  }

  return normalized === 'fs/promises' ? 'fs.promises' : normalized;
};

// Pathlib discards '.' and repeated separators. Resolving '..' here would be
// premature, since a parent component could be a symlink.
const pythonJoin = (parts: readonly string[]): string => {
  const components: string[] = [];
  let root = '';
  let total = 0;

  for (const part of parts) {
    total += part.length;

    if (total > 65_536) {
      return failInspection('A resolved path exceeds its size limit.');
    }

    if (part.startsWith('/')) {
      components.length = 0;
      root = /^\/\/(?!\/)/u.test(part) ? '//' : '/';
    }

    for (const item of part.split('/')) {
      if (item !== '' && item !== '.') {
        components.push(item);
      }
    }
  }

  return root + components.join('/') || '.';
};

// Calls on a module loaded from a reviewed local script carry this prefix and an absolute path.
const REVIEWED_MODULE_PREFIX = 'reviewed-module:';

const isLocalModuleSpecifier = (specifier: string): boolean => /^(?:\.{1,2}\/|\/)/u.test(specifier);

export {
  REVIEWED_MODULE_PREFIX,
  isLocalModuleSpecifier,
  checkMutation,
  guardIteration,
  revision,
  invalidateContainer,
  initialBindings,
  moduleName,
  pythonJoin,
  symbol,
  textValue,
  unknown,
  valueString,
};
