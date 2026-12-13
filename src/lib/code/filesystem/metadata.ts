import { data, requireData, text } from '../data';
import { recordOperation, type OperationContext } from '../operations';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { valueString } from '../values';

const STAT_CALLS = new Set([
  'fs.statSync',
  'fs.lstatSync',
  'fs.existsSync',
  'fs.access',
  'fs.accessSync',
  'fs.stat',
  'fs.lstat',
  'os.stat',
  'os.lstat',
  'os.path.lexists',
  'os.path.exists',
  'os.path.isfile',
  'os.path.isdir',
  'os.path.islink',
  'os.path.getsize',
  'os.path.getmtime',
  'os.path.getctime',
  'os.path.getatime',
]);

const PATH_METADATA = new Set([
  'stat',
  'lstat',
  'exists',
  'is_symlink',
  'is_file',
  'is_dir',
  'is_fifo',
  'is_socket',
  'is_block_device',
  'is_char_device',
]);

const opaqueOperand = (value: Value): boolean =>
  ['opaque-path', 'data', 'text', 'bytes'].includes(value.kind) ||
  (value.kind === 'directory-entry' && value.entryPath === undefined);

// Existence, timestamps and inode metadata reveal neither contents nor
// directory entries. No result of this operation proves a path for a
// later read, listing, mutation, import or process.
const metadataCall = (
  name: string,
  args: readonly Value[],
  context: OperationContext & { readonly deferred: (fn: Value, values: readonly Value[]) => Value },
): Value | null => {
  if (!STAT_CALLS.has(name)) {
    return null;
  }

  const [target, ...options] = args;

  if (target === undefined || options.length > (name.startsWith('fs.') ? 2 : 0)) {
    return failInspection('Metadata checks need a target and checked options.');
  }

  for (const option of options) {
    if (option.kind === 'closure' && name.startsWith('fs.') && !name.endsWith('Sync')) {
      requireData([context.deferred(option, [data, data])]);
    } else {
      requireData([option]);
    }
  }

  if (!opaqueOperand(target) && target.kind !== 'path-set' && target.kind !== 'string-set') {
    recordOperation(context, {
      kind: 'read',
      metadata: true,
      path: valueString(target),
      range: context.range,
    });
  }

  return ['fs.stat', 'fs.statSync', 'fs.lstat', 'fs.lstatSync'].includes(name)
    ? { kind: 'builtin', name: 'fs-stat' }
    : data;
};

const opaquePathCall = (name: string, args: readonly Value[]): Value => {
  requireData(args);

  if (PATH_METADATA.has(name) || ['is_absolute', 'match', 'is_relative_to'].includes(name)) {
    return data;
  }

  if (name === 'as_posix') {
    return text;
  }

  if (
    [
      'resolve',
      'absolute',
      'relative_to',
      'readlink',
      'with_name',
      'with_suffix',
      'with_stem',
      'joinpath',
    ].includes(name)
  ) {
    return { kind: 'opaque-path' };
  }

  return failInspection('Filesystem-derived paths cannot authorize file operations.');
};

export { PATH_METADATA, metadataCall, opaqueOperand, opaquePathCall };
