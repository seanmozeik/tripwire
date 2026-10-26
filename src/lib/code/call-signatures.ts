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
  stdin: stream(['subprocess.DEVNULL']),
  stdout: stream(['subprocess.PIPE', 'subprocess.DEVNULL']),
  stderr: stream(['subprocess.PIPE', 'subprocess.DEVNULL', 'subprocess.STDOUT']),
};

const signatures: Readonly<Record<string, CallSignature>> = {
  ...pythonSignatures,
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
    options: { text: inert, encoding: validateCodec, timeout: inert, ...processStreams },
  },
  'subprocess.run': {
    parameters: ['args'],
    options: {
      text: inert,
      encoding: validateCodec,
      capture_output: inert,
      check: inert,
      timeout: inert,
      ...processStreams,
    },
  },
  'subprocess.call': { parameters: ['args'], options: { timeout: inert, ...processStreams } },
  'subprocess.check_call': { parameters: ['args'], options: { timeout: inert, ...processStreams } },
  sorted: { parameters: ['iterable'], options: { reverse: inert } },
};

const pathSignatures: Readonly<Record<string, CallSignature>> = {
  resolve: { parameters: [], options: { strict: inert } },
  unlink: { parameters: [], options: { missing_ok: inert } },
  symlink_to: { parameters: ['target'], options: { target_is_directory: inert } },
  read_text: { parameters: [], options: { encoding: validateCodec } },
  write_text: { parameters: ['data'], options: { encoding: validateCodec } },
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

  if (fn.receiver.kind === 'path' || fn.receiver.kind === 'path-set') {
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
