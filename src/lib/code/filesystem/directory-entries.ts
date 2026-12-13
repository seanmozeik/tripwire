import { data, text, requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue } from '../values';

type Entry = Extract<Value, { kind: 'directory-entry' }>;

type DirectoryResult = 'entries' | 'names' | 'unknown';

const utf8 = (value: Value | undefined): boolean =>
  value === undefined || (value.kind === 'string' && /^utf-?8$/iu.test(value.value));

// Recursive listings, non-UTF-8 names and unverified options cannot supply
// concrete path components. They may still be counted or printed as data.
const directoryResult = (name: string, options: readonly Value[]): DirectoryResult => {
  requireData(options);

  if (name === 'os.scandir') {
    return options.length === 0 ? 'entries' : 'unknown';
  }

  if (options.length === 0) {
    return 'names';
  }

  if (!name.startsWith('fs.') || options.length !== 1) {
    return 'unknown';
  }

  const [value] = options;

  if (utf8(value)) {
    return 'names';
  }

  if (value?.kind !== 'object' || value.opaque === true) {
    return 'unknown';
  }

  const recursive = value.entries.get('recursive');
  const types = value.entries.get('withFileTypes');

  if (
    !utf8(value.entries.get('encoding')) ||
    (recursive !== undefined && (recursive.kind !== 'boolean' || recursive.value)) ||
    (types !== undefined && types.kind !== 'boolean')
  ) {
    return 'unknown';
  }

  return types?.value === true ? 'entries' : 'names';
};

const asEntries = (names: Value, directory: string | undefined): Value => {
  const python = directory !== undefined;

  if (names.kind !== 'list') {
    return { kind: 'sequence', item: { kind: 'directory-entry' } };
  }

  const prefix =
    directory === undefined || directory === '' || directory.endsWith('/')
      ? (directory ?? '')
      : `${directory}/`;

  const items = names.items.map((name): Entry => {
    if (name.kind !== 'string') {
      return { kind: 'directory-entry' };
    }

    return {
      kind: 'directory-entry',
      filename: name.value,
      ...(python && { entryPath: prefix + name.value }),
    };
  });

  return { kind: 'list', items, unordered: true, ...(python && { directoryStream: true }) };
};

const entryMember = (entry: Entry, member: string): Value => {
  if (member === 'name') {
    return entry.filename === undefined ? text : textValue(entry.filename);
  }

  if (member === 'path' || member === 'parentPath') {
    return member === 'path' && entry.entryPath !== undefined ? textValue(entry.entryPath) : text;
  }

  if (
    [
      'isFile',
      'isDirectory',
      'isSymbolicLink',
      'isBlockDevice',
      'isCharacterDevice',
      'isFIFO',
      'isSocket',
      'is_file',
      'is_dir',
      'is_symlink',
      'stat',
      'inode',
    ].includes(member)
  ) {
    return { kind: 'method', receiver: entry, name: member };
  }

  return failInspection('Unknown directory entry member.');
};

const entryCall = (args: readonly Value[]): Value => {
  if (args.length !== 0) {
    return failInspection('Unexpected directory metadata arguments.');
  }

  return data;
};

export { directoryResult, asEntries, entryMember, entryCall };
