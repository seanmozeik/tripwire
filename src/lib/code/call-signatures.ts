import { bindArguments, type CallArguments, type CallSignature } from './arguments';
import { isPureCall } from './builtins';
import { validateCodec, validateErrorHandler } from './codecs';
import { pureDataCalls, requireData } from './data';
import { pythonSignatures } from './python-library';
import { failInspection } from './syntax';
import type { Value } from './types';
import { archiveSignatures, zipSignatures } from './zipfile';

const inert = (value: Value): void => {
  requireData([value]);
};

// Standard streams and null devices only. A file handle or descriptor would add an
// uninspected write destination, so it needs its own inspected open().
const stream = (allowed: readonly string[]) => (value: Value) => {
  if (value.kind !== 'symbol' || !allowed.includes(value.name)) {
    failInspection('Subprocess stream redirection needs a standard pipe constant.');
  }
};

const processStreams = {
  universal_newlines: inert,
  errors: validateErrorHandler,
  stdin: stream(['subprocess.DEVNULL']),
  stdout: stream(['subprocess.PIPE', 'subprocess.DEVNULL']),
  stderr: stream(['subprocess.PIPE', 'subprocess.DEVNULL', 'subprocess.STDOUT']),
};

const compressedStream: CallSignature = {
  parameters: ['filename', 'mode'],
  options: {
    encoding: validateCodec,
    errors: validateErrorHandler,
    newline: inert,
    compresslevel: inert,
    preset: inert,
  },
};

const signatures: Readonly<Record<string, CallSignature>> = {
  ...pythonSignatures,
  'gzip.open': compressedStream,
  'bz2.open': compressedStream,
  'lzma.open': compressedStream,
  'ast.parse': {
    parameters: ['source', 'filename', 'mode'],
    options: { type_comments: inert, feature_version: inert },
  },
  'ast.dump': {
    parameters: ['node'],
    options: {
      annotate_fields: inert,
      include_attributes: inert,
      indent: inert,
      show_empty: inert,
    },
  },
  'gzip.compress': { parameters: ['data'], options: { compresslevel: inert, mtime: inert } },
  'os.makedirs': { parameters: ['name', 'mode'], options: { exist_ok: inert } },
  'os.mkdir': { parameters: ['path', 'mode'] },
  'os.stat': { parameters: ['path'], options: { follow_symlinks: inert } },
  'os.lstat': { parameters: ['path'] },
  'difflib.SequenceMatcher': { parameters: ['isjunk', 'a', 'b'], options: { autojunk: inert } },
  ...zipSignatures,
  // The csv module documents newline='' for every file it reads or writes.
  open: {
    parameters: ['file', 'mode'],
    options: {
      encoding: validateCodec,
      errors: validateErrorHandler,
      newline: inert,
      buffering: inert,
    },
  },
  'json.dump': {
    parameters: ['obj', 'fp'],
    options: { indent: inert, sort_keys: inert, ensure_ascii: inert, separators: inert },
  },
  'json.dumps': {
    parameters: ['obj'],
    options: { indent: inert, sort_keys: inert, ensure_ascii: inert, separators: inert },
  },
  're.sub': {
    parameters: ['pattern', 'repl', 'string', 'count', 'flags'],
    defaults: { count: { kind: 'number', value: 0 } },
  },
  'subprocess.check_output': {
    parameters: ['args'],
    options: {
      input: inert,
      text: inert,
      encoding: validateCodec,
      timeout: inert,
      ...processStreams,
    },
  },
  'subprocess.run': {
    parameters: ['args'],
    options: {
      input: inert,
      text: inert,
      encoding: validateCodec,
      capture_output: inert,
      check: inert,
      timeout: inert,
      ...processStreams,
    },
  },
  'subprocess.Popen': {
    parameters: ['args'],
    options: { text: inert, encoding: validateCodec, bufsize: inert, ...processStreams },
  },
  'subprocess.call': { parameters: ['args'], options: { timeout: inert, ...processStreams } },
  'subprocess.check_call': { parameters: ['args'], options: { timeout: inert, ...processStreams } },
  sorted: { parameters: ['iterable'], options: { reverse: inert } },
};

const pathSignatures: Readonly<Record<string, CallSignature>> = {
  stat: { parameters: [], options: { follow_symlinks: inert } },
  exists: { parameters: [], options: { follow_symlinks: inert } },
  is_file: { parameters: [], options: { follow_symlinks: inert } },
  is_dir: { parameters: [], options: { follow_symlinks: inert } },
  open: {
    parameters: ['mode'],
    options: {
      encoding: validateCodec,
      errors: validateErrorHandler,
      newline: inert,
      buffering: inert,
    },
  },
  resolve: { parameters: [], options: { strict: inert } },
  unlink: { parameters: [], options: { missing_ok: inert } },
  symlink_to: { parameters: ['target'], options: { target_is_directory: inert } },
  read_text: {
    parameters: [],
    options: { encoding: validateCodec, errors: validateErrorHandler, newline: inert },
  },
  write_text: {
    parameters: ['data'],
    options: { encoding: validateCodec, errors: validateErrorHandler, newline: inert },
  },
  mkdir: { parameters: [], options: { parents: inert, exist_ok: inert } },
};

const specialBuiltinSignature = (receiver: Value, name: string): CallSignature | undefined => {
  if (receiver.kind !== 'builtin') {
    return undefined;
  }

  if (receiver.name === 'zlib-decompressor' && name === 'decompress') {
    return { parameters: ['data', 'max_length'] };
  }

  if (receiver.name === 'datetime' && name === 'isoformat') {
    return { parameters: [], options: { timespec: inert, sep: inert } };
  }

  return undefined;
};

const signatureFor = (fn: Value): CallSignature | undefined => {
  if (fn.kind === 'symbol') {
    if (Object.hasOwn(signatures, fn.name)) {
      return signatures[fn.name];
    }

    // Pure calls take inert keyword data, such as dict(a=1) or random.sample(k=2).
    return isPureCall(fn.name) || pureDataCalls.has(fn.name)
      ? { parameters: [], anyOption: inert }
      : undefined;
  }

  if (fn.kind !== 'method') {
    return undefined;
  }

  const builtin = specialBuiltinSignature(fn.receiver, fn.name);

  if (builtin !== undefined) {
    return builtin;
  }

  if (fn.receiver.kind === 'archive' && fn.receiver.format === 'tar') {
    return undefined;
  }

  if (fn.receiver.kind === 'archive') {
    return Object.hasOwn(archiveSignatures, fn.name) ? archiveSignatures[fn.name] : undefined;
  }

  if (
    fn.receiver.kind === 'path' ||
    fn.receiver.kind === 'path-set' ||
    fn.receiver.kind === 'opaque-path'
  ) {
    return Object.hasOwn(pathSignatures, fn.name) ? pathSignatures[fn.name] : undefined;
  }

  if (['string', 'text', 'data'].includes(fn.receiver.kind) && fn.name === 'splitlines') {
    return { parameters: ['keepends'] };
  }

  if (
    ['string', 'text', 'bytes'].includes(fn.receiver.kind) &&
    ['decode', 'encode'].includes(fn.name)
  ) {
    return { parameters: ['encoding'], options: { errors: validateErrorHandler } };
  }

  // Methods of inert data and of in-memory objects take keywords that are plain data, such as
  // split(maxsplit=1) or format(name=value). A callback keyword is not data and stays rejected.
  if (
    ['string', 'text', 'data', 'list', 'object', 'counter', 'builtin'].includes(fn.receiver.kind)
  ) {
    return { parameters: [], anyOption: inert };
  }

  return undefined;
};

const normalizeCallArguments = (fn: Value, input: CallArguments): readonly Value[] =>
  bindArguments(input, signatureFor(fn));

export { normalizeCallArguments };
