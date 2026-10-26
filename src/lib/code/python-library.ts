import path from 'node:path';

import type { CallSignature } from './arguments';
import { hashConstructor } from './builtins';
import { data, requireData } from './data';
import { recordOperation, type OperationContext } from './operations';
import { pythonDataCall, pythonDataSignatures } from './python/data-api';
import { failInspection } from './syntax';
import { tarCall, tarfileSignatures } from './tarfile';
import { tempfileCall, tempfileSignatures } from './tempfile';
import type { Value } from './types';
import { valueString } from './values';
import { xmlCall, xmlSignatures } from './xml-etree';
import { openArchive } from './zipfile';

const inert = (value: Value): void => {
  requireData([value]);
};

const diffSignature: CallSignature = {
  parameters: ['a', 'b', 'fromfile', 'tofile', 'fromfiledate', 'tofiledate', 'n', 'lineterm'],
  defaults: {
    fromfile: { kind: 'string', value: '' },
    tofile: { kind: 'string', value: '' },
    fromfiledate: { kind: 'string', value: '' },
    tofiledate: { kind: 'string', value: '' },
    n: { kind: 'number', value: 3 },
    lineterm: { kind: 'string', value: '\n' },
  },
};

// CSV format parameters are plain values. A dialect must also be inert data, so
// a Dialect subclass with uninspected methods cannot pass.
const csvSignature = (parameters: readonly string[]): CallSignature => ({
  parameters,
  defaults: Object.fromEntries(parameters.slice(1).map((name) => [name, data])),
  options: Object.fromEntries(
    [
      'delimiter',
      'doublequote',
      'escapechar',
      'lineterminator',
      'quotechar',
      'quoting',
      'skipinitialspace',
      'strict',
    ].map((name) => [name, inert]),
  ),
});

const pythonSignatures: Readonly<Record<string, CallSignature>> = {
  ...pythonDataSignatures,
  'glob.glob': { parameters: ['pathname'], options: { recursive: inert } },
  'glob.iglob': { parameters: ['pathname'], options: { recursive: inert } },
  'difflib.unified_diff': diffSignature,
  'difflib.context_diff': diffSignature,
  // The factory is a built-in type name. Any other callable would run inside the instance.
  'dataclasses.field': {
    parameters: [],
    options: {
      default_factory: (value: Value) => {
        if (
          value.kind !== 'symbol' ||
          !['list', 'dict', 'set', 'tuple', 'int', 'float', 'str', 'bool'].includes(value.name)
        ) {
          failInspection('A dataclass field factory must be a built-in type name.');
        }
      },
    },
    anyOption: inert,
  },
  'hmac.new': { parameters: ['key', 'msg', 'digestmod'] },
  'io.StringIO': { parameters: ['initial_value'], options: { newline: inert } },
  'io.BytesIO': { parameters: ['initial_bytes'] },
  'csv.reader': csvSignature(['csvfile', 'dialect']),
  'csv.DictReader': csvSignature(['f', 'fieldnames', 'restkey', 'restval', 'dialect']),
  'csv.writer': csvSignature(['csvfile', 'dialect']),
  'csv.DictWriter': csvSignature(['f', 'fieldnames', 'restval', 'extrasaction', 'dialect']),
  ...tarfileSignatures,
  ...tempfileSignatures,
  ...xmlSignatures,
};

const isStream = (value: Value | undefined, names: readonly string[]): boolean =>
  value?.kind === 'file' ||
  (value?.kind === 'builtin' && value.name === 'io-buffer') ||
  (value?.kind === 'symbol' && names.includes(value.name));

// CSV readers decode rows into inert data. Writers serialize inert rows to a
// file handle whose open() call was already checked, or to standard output.
const csvCall = (name: string, args: readonly Value[]): Value | null => {
  const [stream, ...options] = args;

  if (name === 'csv.reader' || name === 'csv.DictReader') {
    if (stream === undefined) {
      return failInspection('CSV input needs a known file, stdin, or inert lines.');
    }

    requireData(isStream(stream, ['sys.stdin']) ? options : args);

    return data;
  }

  if (name === 'csv.writer' || name === 'csv.DictWriter') {
    if (!isStream(stream, ['sys.stdout', 'sys.stderr'])) {
      return failInspection('CSV output needs a known file handle or standard output.');
    }

    requireData(options);

    return { kind: 'builtin', name: 'csv-writer' };
  }

  return null;
};

const collectionsCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'collections.Counter') {
    requireData(args);

    if (args.length > 1) {
      return failInspection('Counter accepts at most one data input.');
    }

    return { kind: 'counter' };
  }

  if (name === 'collections.defaultdict') {
    const [factory, ...initial] = args;

    if (
      args.length > 2 ||
      factory?.kind !== 'symbol' ||
      !['int', 'float', 'str', 'list', 'dict', 'set', 'tuple', 'bool'].includes(factory.name)
    ) {
      return failInspection('defaultdict needs a known inert built-in factory.');
    }

    requireData(initial);

    return data;
  }

  return null;
};

const globCall = (args: readonly Value[], context: OperationContext): Value => {
  if (args.length !== 1) {
    return failInspection('Globbing needs a literal pattern.');
  }

  const pattern = valueString(args[0]);
  const prefix = pattern.split(/[?*[]/u)[0] ?? '';

  // A prefix ending in a slash is itself the listed directory.
  recordOperation(context, {
    kind: 'read',
    path: prefix.endsWith('/') ? prefix : path.posix.dirname(prefix),
    range: context.range,
    listing: { recursive: pattern.includes('**'), pattern },
  });

  return data;
};

const pythonLibraryCall = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): Value | null => {
  if (hashConstructor.test(name)) {
    requireData(args);

    if (args.length > (name === 'hashlib.new' ? 2 : 1)) {
      return failInspection('Unsupported hash constructor options.');
    }

    return { kind: 'hash' };
  }

  const module =
    pythonDataCall(name, args, context) ??
    collectionsCall(name, args) ??
    tarCall(name, args, context) ??
    tempfileCall(name, args, context) ??
    xmlCall(name, args, context);

  if (module !== null) {
    return module;
  }

  if (['glob.glob', 'glob.iglob'].includes(name)) {
    return globCall(args, context);
  }

  if (name === 'zipfile.ZipFile') {
    return openArchive(args, context);
  }

  if (name === 'zipfile.is_zipfile') {
    if (args.length !== 1) {
      return failInspection('ZIP inspection needs one file path.');
    }

    recordOperation(context, { kind: 'read', path: valueString(args[0]), range: context.range });

    return data;
  }

  if (
    [
      'difflib.unified_diff',
      'difflib.context_diff',
      'difflib.ndiff',
      'difflib.get_close_matches',
    ].includes(name)
  ) {
    requireData(args);

    return data;
  }

  return csvCall(name, args);
};

export { pythonLibraryCall, pythonSignatures };
