import path from 'node:path';

import type { CallSignature } from '../arguments';
import { data } from '../data';
import { recordOperation, type OperationContext } from '../operations';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue, valueString } from '../values';
import { listedPaths } from './path-listing';

const globSignature: CallSignature = {
  parameters: ['pathname', 'root_dir', 'recursive', 'include_hidden'],
  defaults: {
    root_dir: textValue('.'),
    recursive: { kind: 'boolean', value: false },
    include_hidden: { kind: 'boolean', value: false },
  },
};

const flag = (input: Value | undefined): boolean => {
  if (input === undefined) {
    return false;
  }

  if (input.kind !== 'boolean') {
    return failInspection('Globbing needs literal traversal and visibility flags.');
  }

  return input.value;
};

// Root_dir changes where names are discovered, never where a later open()
// resolves them. Keep the spelling of the submitted prefix, including "./".
const relativeNames = (
  matches: readonly Value[],
  directory: string,
  prefix: string,
  slash: boolean,
): readonly Value[] => {
  const resolvedPrefix = path.posix.join(directory, '_').slice(0, -1);

  return matches.flatMap((match) => {
    const target = valueString(match);

    if (!target.startsWith(resolvedPrefix)) {
      return failInspection('A glob match left its checked directory.');
    }

    const rest = target.slice(resolvedPrefix.length);

    if ((rest === '' || rest === './') && target.endsWith('/')) {
      return prefix === '' ? [] : [textValue(prefix)];
    }

    return [textValue(prefix + rest + (slash && !rest.endsWith('/') ? '/' : ''))];
  });
};

const searchLocation = (pattern: string, root: string, recursive: boolean) => {
  const absolute = path.posix.isAbsolute(pattern);
  const search = absolute || root === '.' || root === '' ? pattern : path.posix.join(root, pattern);
  const prefix = pattern.split(/[?*[]/u)[0] ?? '';
  const before = prefix.slice(0, prefix.lastIndexOf('/') + 1);
  const directory = absolute ? before : path.posix.join(root || '.', before || '.');
  const suffix = pattern.slice(before.length);
  const parts = suffix.split('/');
  const recursiveGlob = recursive && parts.includes('**');

  // Glob treats a double star as a single star unless recursive=True.
  const relative = recursive
    ? suffix
    : parts.map((segment) => (segment === '**' ? '*' : segment)).join('/');

  const supported =
    relative !== '' &&
    !pattern.includes('//') &&
    !relative.includes('/./') &&
    parts.filter((part) => part === '**').length <= 1;

  return { search, directory, before, recursiveGlob, relative, supported };
};

const globCall = (args: readonly Value[], context: OperationContext): Value => {
  if (args.length < 1 || args.length > 4) {
    return failInspection('Globbing needs a literal pattern.');
  }

  const [pathname, base, recurse, hidden] = args;
  const pattern = valueString(pathname);
  const root = base === undefined ? '.' : valueString(base);
  const recursive = flag(recurse);
  const includeHidden = flag(hidden);

  if (
    pattern.includes('\0') ||
    root.includes('\0') ||
    root.split('/').includes('..') ||
    pattern.split('/').includes('..')
  ) {
    return failInspection('The glob root cannot be checked.');
  }

  const { search, directory, before, recursiveGlob, relative, supported } = searchLocation(
    pattern,
    root,
    recursive,
  );

  const result = supported
    ? listedPaths(
        directory,
        relative,
        false,
        context,
        includeHidden ? 'glob-hidden' : 'glob',
        (matches) => relativeNames(matches, directory, before, pattern.endsWith('/')),
      )
    : data;

  recordOperation(context, {
    kind: 'read',
    path: directory,
    range: context.range,
    listing: {
      recursive: recursiveGlob,
      pattern: search,
      ...(includeHidden && { includeHidden: true }),
      ...(result.kind === 'list' && { snapshot: true }),
    },
  });

  return result;
};

export { globSignature, globCall };
