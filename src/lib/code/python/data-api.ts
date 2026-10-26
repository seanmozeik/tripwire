import type { CallSignature } from '../arguments';
import { data, requireData, text } from '../data';
import { recordOperation, type OperationContext } from '../operations';
import { checkStreamRead } from '../resource-bounds';
import { failInspection } from '../syntax';
import type { Value } from '../types';

const inert = (value: Value): void => {
  requireData([value]);
};

const formattingOptions = { compact: inert, sort_dicts: inert, underscore_numbers: inert };

const formattingDefaults = {
  indent: { kind: 'number', value: 1 },
  width: { kind: 'number', value: 80 },
  depth: data,
} satisfies Readonly<Record<string, Value>>;

const pythonDataSignatures: Readonly<Record<string, CallSignature>> = {
  'plistlib.load': {
    parameters: ['fp'],
    options: {
      dict_type: (value) => {
        if (value.kind !== 'symbol' || value.name !== 'dict') {
          failInspection('Plist decoding needs the plain built-in dictionary type.');
        }
      },
    },
  },
  'pprint.pprint': {
    parameters: ['object', 'stream', 'indent', 'width', 'depth'],
    defaults: { stream: { kind: 'symbol', name: 'sys.stdout' }, ...formattingDefaults },
    options: formattingOptions,
  },
  'pprint.pp': { parameters: ['object'], options: formattingOptions },
  'pprint.pformat': {
    parameters: ['object', 'indent', 'width', 'depth'],
    defaults: formattingDefaults,
    options: formattingOptions,
  },
  'zlib.crc32': { parameters: ['data', 'value'] },
  'zlib.adler32': { parameters: ['data', 'value'] },
  'zlib.compress': {
    parameters: ['data', 'level', 'wbits'],
    defaults: { level: { kind: 'number', value: -1 }, wbits: { kind: 'number', value: 15 } },
  },
  'zlib.decompressobj': {
    parameters: ['wbits', 'zdict'],
    defaults: { wbits: { kind: 'number', value: 15 } },
  },
};

const bytesInput = (value: Value | undefined): void => {
  if (value?.kind !== 'bytes') {
    failInspection('The byte operation needs inspected bytes.');
  }
};

const pprintCall = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): Value | null => {
  if (!['pprint.pprint', 'pprint.pp', 'pprint.pformat'].includes(name)) {
    return null;
  }

  const [input, destination, ...format] = args;

  if (
    input === undefined ||
    args.length > ({ 'pprint.pformat': 4, 'pprint.pp': 1, 'pprint.pprint': 5 }[name] ?? 0)
  ) {
    return failInspection('Pretty printing needs plain data and supported formatting options.');
  }

  requireData([input]);

  if (name === 'pprint.pformat') {
    requireData(args.slice(1));

    return text;
  }

  requireData(format);

  if (destination !== undefined) {
    if (destination.kind === 'file') {
      recordOperation(context, { kind: 'write', path: destination.path, range: context.range });
    } else if (
      destination.kind !== 'symbol' ||
      !['sys.stdout', 'sys.stderr'].includes(destination.name)
    ) {
      return failInspection('Pretty printing needs a checked file or standard output.');
    }
  }

  return data;
};

const zlibCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'zlib.decompressobj') {
    requireData(args);

    if (args.length > 2) {
      return failInspection('The decompressor accepts only a window size and byte dictionary.');
    }

    if (args[1] !== undefined) {
      bytesInput(args[1]);
    }

    return { kind: 'builtin', name: 'zlib-decompressor' };
  }

  if (!['zlib.crc32', 'zlib.adler32', 'zlib.compress'].includes(name)) {
    return null;
  }

  bytesInput(args[0]);
  requireData(args);

  if (args.length > (name === 'zlib.compress' ? 3 : 2)) {
    return failInspection('The byte operation has unsupported options.');
  }

  return name === 'zlib.compress' ? { kind: 'bytes' } : data;
};

const pythonDataCall = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): Value | null => {
  if (name === 'plistlib.load') {
    const [stream] = args;

    if (args.length !== 1 || stream?.kind !== 'file') {
      return failInspection('Plist decoding needs one checked file stream.');
    }

    checkStreamRead(stream.path, context.cwd);
    recordOperation(context, { kind: 'read', path: stream.path, range: context.range });

    return data;
  }

  return pprintCall(name, args, context) ?? zlibCall(name, args);
};

const pythonDataMethod = (receiver: string, name: string, args: readonly Value[]): Value | null => {
  if (receiver !== 'zlib-decompressor') {
    return null;
  }

  // Zlib decompression bufsize and decompressobj.flush(length) use allocation
  // hints, not output caps. Only decompress(max_length) has a hard output bound.
  const [input, limit] = args;

  if (
    name !== 'decompress' ||
    args.length !== 2 ||
    limit?.kind !== 'number' ||
    !Number.isSafeInteger(limit.value) ||
    limit.value <= 0 ||
    limit.value > 10_000_000
  ) {
    return failInspection(
      'Decompression needs a positive literal output cap up to ten million bytes.',
    );
  }

  bytesInput(input);

  return { kind: 'bytes' };
};

export { pythonDataCall, pythonDataMethod, pythonDataSignatures };
