import type { CallSignature } from './arguments';
import { data, requireData } from './data';
import { recordOperation, type OperationContext } from './operations';
import { failInspection } from './syntax';
import type { Value } from './types';
import { valueString } from './values';

const tarfileSignatures: Readonly<Record<string, CallSignature>> = {
  'tarfile.open': {
    parameters: ['name', 'mode'],
    defaults: { mode: { kind: 'string', value: 'r' } },
  },
  'tarfile.is_tarfile': { parameters: ['name'] },
};

// Only reading modes. Writing or appending archives is not inspected.
const READ_MODE = /^r(?:[:|](?:|\*|gz|bz2|xz|zst))?$/u;

const openTar = (args: readonly Value[], context: OperationContext): Value => {
  if (args.length < 1 || args.length > 2) {
    return failInspection('Tar constructor options are not inspected.');
  }

  const [file, modeValue] = args;
  const target = valueString(file);
  const mode = modeValue === undefined ? 'r' : valueString(modeValue);

  if (!READ_MODE.test(mode)) {
    return failInspection('Tar archives are inspected for reading and listing only.');
  }

  recordOperation(context, { kind: 'read', path: target, range: context.range });

  return { kind: 'archive', path: target, format: 'tar' };
};

const tarCall = (name: string, args: readonly Value[], context: OperationContext): Value | null => {
  if (name === 'tarfile.open') {
    return openTar(args, context);
  }

  if (name === 'tarfile.is_tarfile') {
    if (args.length !== 1) {
      return failInspection('Tar inspection needs one file path.');
    }

    recordOperation(context, { kind: 'read', path: valueString(args[0]), range: context.range });

    return data;
  }

  return null;
};

const tarMethod = (member: string, args: readonly Value[]): Value => {
  requireData(args);

  if (['getnames', 'list', 'close'].includes(member) && args.length <= 1) {
    return data;
  }

  if (member === 'getmembers' && args.length === 0) {
    return { kind: 'sequence', item: { kind: 'builtin', name: 'tar-info' } };
  }

  if (member === 'getmember' && args.length === 1) {
    return { kind: 'builtin', name: 'tar-info' };
  }

  if (member === 'extractfile' && args.length === 1) {
    return { kind: 'builtin', name: 'tar-file' };
  }

  if (['extract', 'extractall', 'add', 'addfile'].includes(member)) {
    return failInspection(
      'Tar extraction and writing need verified member destinations. Read named members and write them to explicit paths.',
    );
  }

  return failInspection(`Unsupported tar method: ${member}.`);
};

export { tarCall, tarfileSignatures, tarMethod };
