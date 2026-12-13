import { type Dirent, lstatSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

import { listProtect } from '../../../rules/list-protect';
import { filenamePattern } from '../../filename-pattern';
import { data, text } from '../data';
import { joinValues } from '../evaluation/choices';
import { recordOperation, type OperationContext } from '../operations';
import { assertStableListing } from '../resolved-paths';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { guardIteration, textValue, valueString } from '../values';
import { asEntries, directoryResult } from './directory-entries';

const globSegment = (segment: string) =>
  filenamePattern(segment) ?? failInspection('A glob segment exceeds the inspection budget.');

interface LiteralTraversal {
  readonly submitted: string;
  readonly absolute: string;
  readonly last: boolean;
  readonly directoriesOnly: boolean;
  readonly add: (target: string) => void;
  readonly descend: (target: string) => void;
}

const visitMatch = (
  entry: Pick<Dirent, 'isDirectory' | 'isSymbolicLink'>,
  target: string,
  context: LiteralTraversal,
): void => {
  if (context.last) {
    if (!context.directoriesOnly || entry.isDirectory() || entry.isSymbolicLink()) {
      context.add(target);
    }
  } else if (entry.isSymbolicLink()) {
    failInspection('Glob traversal through a directory symlink is not inspected.');
  } else if (entry.isDirectory()) {
    context.descend(target);
  }
};

const inspectLiteralSegment = (segment: string | undefined, context: LiteralTraversal): boolean => {
  if (segment === undefined || /[*?[]/u.test(segment)) {
    return false;
  }

  // Pathlib resolves literal components through the filesystem. On a case-insensitive
  // volume, matching directory-entry text would miss a valid differently-cased path.
  const target = path.posix.join(context.submitted, segment);
  let entry;

  try {
    entry = lstatSync(path.resolve(context.absolute, segment));
  } catch (cause) {
    if (
      cause instanceof Error &&
      'code' in cause &&
      (cause.code === 'ENOENT' || cause.code === 'ENOTDIR')
    ) {
      return true;
    }

    return failInspection('The literal glob path could not be verified.');
  }

  visitMatch(entry, target, context);

  return true;
};

const MAX_MATCHES = 1024;
const GROUP_SIZE = 16;

// An unordered list represents possible elements, never a length or ordering.
// Visit every member of each group at file operations. If the full set does
// not fit, forget all names so even the first match cannot justify a read.
const candidates = (items: readonly Value[], paths = false): readonly Value[] => {
  if (items.length <= 128) {
    return items;
  }

  if (items.length > MAX_MATCHES) {
    return [paths ? { kind: 'opaque-path' } : text];
  }

  const groups: Value[] = [];

  for (let index = 0; index < items.length; index += GROUP_SIZE) {
    groups.push(joinValues(items.slice(index, index + GROUP_SIZE)));
  }

  return groups;
};

const walkRow = (parent: Value, directories: readonly Value[], files: readonly Value[]): Value => {
  const children: Value = { kind: 'list', unordered: true, items: candidates(directories) };
  guardIteration(children);

  return {
    kind: 'list',
    items: [parent, children, { kind: 'list', unordered: true, items: candidates(files) }],
  };
};

const visitDirectory = (
  submitted: string,
  entries: readonly Dirent[],
  mode: 'walk' | 'names',
  rows: Value[],
  descend: (name: string) => void,
): void => {
  const directories: Value[] = [];
  const files: Value[] = [];

  for (const entry of entries) {
    const name = textValue(entry.name);

    if (mode === 'names') {
      rows.push(name);
    } else if (entry.isDirectory()) {
      directories.push(name);
    } else {
      // A symlink can be classified in either list, but walk with the
      // default followlinks=False never recursively enters it.
      if (entry.isSymbolicLink()) {
        directories.push(name);
      }

      files.push(name);
    }
  }

  if (mode === 'walk') {
    if (rows.length <= 128) {
      rows.push(walkRow(textValue(submitted), directories, files));
    }

    for (const entry of entries) {
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        descend(entry.name);
      }
    }
  }
};

type ListingMode = 'pathlib' | 'glob' | 'glob-hidden' | 'walk' | 'names';

const descendGlob = (
  entries: readonly Dirent[],
  mode: ListingMode,
  descend: (name: string) => void,
): void => {
  for (const entry of mode === 'glob'
    ? entries.filter((item) => !item.name.startsWith('.'))
    : entries) {
    if (mode !== 'pathlib' && entry.isSymbolicLink()) {
      return failInspection('Recursive Python glob may follow a directory symlink.');
    }

    if (entry.isDirectory() && !entry.isSymbolicLink()) {
      descend(entry.name);
    }
  }
};

const globEntries = (
  entries: readonly Dirent[],
  mode: string,
  segment: string | undefined,
): readonly Dirent[] =>
  mode === 'glob' && segment?.startsWith('.') !== true
    ? entries.filter((entry) => !entry.name.startsWith('.'))
    : entries;

// A terminal recursive glob also matches the directory prefix itself.
// pathlib can include files here on newer runtimes, so cover those too.
const terminalGlob = (
  directory: string,
  mode: ListingMode,
  entries: readonly Dirent[],
  repeat: boolean,
  directoriesOnly: boolean,
  add: (name: string) => void,
): void => {
  if (mode === 'pathlib') {
    add(directory);
  } else if (!repeat) {
    add(path.posix.join(directory, './'));
  }

  for (const entry of globEntries(entries, mode, '**')) {
    if (!directoriesOnly || entry.isDirectory() || entry.isSymbolicLink()) {
      add(path.posix.join(directory, entry.name));
    }
  }
};

const listAt = (
  directory: string,
  pattern: string | undefined,
  recursive: boolean,
  context: OperationContext,
  mode: ListingMode,
): readonly Value[] | null => {
  if (context.cwd === null && !path.isAbsolute(directory)) {
    return failInspection('Directory inspection needs a known working directory.');
  }

  const rows: Value[] = [];

  const root =
    context.cwd === null ? path.resolve(directory) : path.resolve(context.cwd, directory);

  try {
    if (!statSync(root).isDirectory()) {
      return null;
    }
  } catch {
    // Listing-only source never needed the directory to exist at inspection time.
    // No concrete path is invented for a following operation.
    return null;
  }

  const segments =
    pattern === undefined
      ? ['*']
      : pattern.split('/').filter((part) => part !== '.' && part !== '');

  if (pattern !== undefined && (path.posix.isAbsolute(pattern) || segments.length === 0)) {
    return failInspection('Path globs require a nonempty relative pattern.');
  }

  if (segments.length > 128 || segments.some((part) => part !== '**' && part.includes('**'))) {
    return failInspection('Unverified recursive glob segment.');
  }

  if (segments.includes('..')) {
    return failInspection('Parent-directory glob traversal is not inspected.');
  }

  if (recursive) {
    segments.unshift('**');
  }

  const matchers = segments.map((segment) => (segment === '**' ? null : globSegment(segment)));
  const results = new Set<string>();
  const visited = new Set<string>();
  let entriesInspected = 0;
  let directoriesInspected = 0;

  const add = (target: string): void => {
    // Retain one overflow marker. Traversal and directory checks continue.
    if (results.size <= MAX_MATCHES) {
      results.add(target);
    }
  };

  const directoriesOnly = pattern?.endsWith('/') === true;

  const walk = (submitted: string, index: number, depth: number, repeat = false): void => {
    const key = `${submitted}\0${index}`;

    if (visited.has(key)) {
      return;
    }

    visited.add(key);

    directoriesInspected += 1;

    if (depth > 32 || directoriesInspected > 512) {
      failInspection('Directory traversal exceeds its inspection budget.');
    }

    const absolute =
      context.cwd === null ? path.resolve(submitted) : path.resolve(context.cwd, submitted);

    assertStableListing(submitted, context);
    const protection = listProtect(absolute, { recursive: false }, context.cwd);

    if (protection.kind === 'deny') {
      failInspection(protection.message);
    }

    const segment = segments[index];
    const matcher = matchers[index];

    const traversal = {
      submitted,
      absolute,
      last: index === segments.length - 1,
      directoriesOnly,
      add,
      descend: (target: string) => {
        walk(target, index + 1, depth + 1);
      },
    };

    if (inspectLiteralSegment(segment, traversal)) {
      return;
    }

    let entries;

    try {
      entries = readdirSync(absolute, { withFileTypes: true });
    } catch {
      return failInspection('The directory listing could not be verified.');
    }

    if (entries.some((item) => item.name.includes('\uFFFD'))) {
      return failInspection('A directory entry has ambiguous filename encoding.');
    }

    entriesInspected += entries.length;

    if (entriesInspected > 4096) {
      failInspection('Directory entries exceed the inspection budget.');
    }

    const descend = (name: string): void => {
      // Os.walk yields the original spelling of the root, including "./".
      const child =
        mode === 'walk'
          ? submitted + (submitted.endsWith('/') ? '' : '/') + name
          : path.posix.join(submitted, name);

      walk(child, index, depth + 1, true);
    };

    if (mode === 'walk' || mode === 'names') {
      visitDirectory(submitted, entries, mode, rows, descend);

      return;
    }

    if (segment === '**') {
      if (index === segments.length - 1) {
        terminalGlob(submitted, mode, entries, repeat, directoriesOnly, add);
      } else {
        walk(submitted, index + 1, depth);
      }

      descendGlob(entries, mode, descend);

      return;
    }

    const visible = globEntries(entries, mode, segment);

    for (const entry of visible) {
      if (matcher?.(entry.name) === true) {
        const target = path.posix.join(submitted, entry.name);

        visitMatch(entry, target, traversal);
      }
    }
  };

  walk(directory, 0, 0);

  if (mode === 'names' || mode === 'walk') {
    return rows;
  }

  return [...results]
    .toSorted()
    .map((target): Value =>
      mode === 'pathlib' ? { kind: 'path', path: target } : textValue(target),
    );
};

// Inspect all roots even after losing precision. One unresolved branch
// invalidates the entire snapshot and a later root may be protected.
const listRoots = (
  directory: string,
  pattern: string | undefined,
  recursive: boolean,
  context: OperationContext,
  mode: ListingMode,
): readonly Value[] | null => {
  if (context.cwdChoices === undefined || path.isAbsolute(directory)) {
    return listAt(directory, pattern, recursive, context, mode);
  }

  const items: Value[] = [];
  let unknown = false;

  for (const cwd of context.cwdChoices) {
    const snapshot = listAt(
      directory,
      pattern,
      recursive,
      { ...context, cwd, cwdChoices: undefined },
      mode,
    );

    if (snapshot === null) {
      unknown = true;
    } else if (items.length <= MAX_MATCHES) {
      items.push(...snapshot.slice(0, MAX_MATCHES + 1 - items.length));
    }
  }

  return unknown ? null : items;
};

const listedPaths = (
  directory: string,
  pattern: string | undefined,
  recursive: boolean,
  context: OperationContext,
  mode: ListingMode = 'pathlib',
  project?: (matches: readonly Value[]) => readonly Value[],
): Value => {
  const items = listRoots(directory, pattern, recursive, context, mode);

  if (mode === 'walk') {
    const rows = items !== null && items.length <= 128 ? items : [walkRow(text, [text], [text])];

    return { kind: 'list', unordered: true, items: rows };
  }

  if (items === null) {
    return data;
  }

  // Glob.root_dir changes the search base, not the later caller's cwd.
  const names = project === undefined || items.length > MAX_MATCHES ? items : project(items);

  return { kind: 'list', unordered: true, items: candidates(names, mode === 'pathlib') };
};

const directoryValues = (
  name: string,
  args: readonly Value[],
  context: OperationContext,
): Value => {
  const implicit = (name === 'os.listdir' || name === 'os.scandir') && args.length === 0;
  const directory = implicit ? '.' : valueString(args[0]);
  const format = directoryResult(name, args.slice(1));
  const recursive = name === 'os.walk' || format === 'unknown';

  const names: Value =
    format === 'unknown'
      ? { kind: 'data' }
      : listedPaths(directory, undefined, false, context, name === 'os.walk' ? 'walk' : 'names');

  const prefix = implicit ? '' : directory;
  const scandir = name === 'os.scandir' ? prefix : undefined;
  const result = format === 'entries' ? asEntries(names, scandir) : names;

  recordOperation(context, {
    kind: 'read',
    path: directory,
    range: context.range,
    listing: { recursive, ...(result.kind === 'list' && { snapshot: true }) },
  });

  return result;
};

export { listedPaths, directoryValues };
