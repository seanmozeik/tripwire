import { lstatSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

import { listProtect } from '../../../rules/list-protect';
import type { OperationContext } from '../operations';
import { assertStableListing } from '../resolved-paths';
import { failInspection } from '../syntax';
import type { Value } from '../types';

const globSegment = (segment: string): Bun.Glob => {
  // Python does not have brace expansion, extglobs, backslash escapes, or [^x] negation.
  // Reject these ambiguous forms rather than silently enumerate a different set of files.
  if (
    segment.startsWith('!') ||
    /[{}\\]/u.test(segment) ||
    /[?*+@!]\(/u.test(segment) ||
    segment.includes('[^')
  ) {
    return failInspection('This glob pattern has syntax whose Python meaning is not inspected.');
  }

  if (segment.includes('**') && segment !== '**') {
    return failInspection('Recursive glob wildcards must occupy a complete path segment.');
  }

  // Bun and Python disagree on malformed classes. Keep those patterns uninspected.
  let remaining = segment;

  while (remaining.includes('[')) {
    const start = remaining.indexOf('[');
    const end = remaining.indexOf(']', start + (remaining[start + 1] === '!' ? 3 : 2));

    if (end === -1) {
      return failInspection('Unclosed glob character class.');
    }

    remaining = remaining.slice(end + 1);
  }

  return new Bun.Glob(segment);
};

interface LiteralTraversal {
  readonly submitted: string;
  readonly absolute: string;
  readonly last: boolean;
  readonly add: (target: string) => void;
  readonly descend: (target: string) => void;
}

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

  if (context.last) {
    context.add(target);
  } else if (entry.isSymbolicLink()) {
    failInspection('Glob traversal through a directory symlink is not inspected.');
  } else if (entry.isDirectory()) {
    context.descend(target);
  }

  return true;
};

const listedPaths = (
  directory: string,
  pattern: string | undefined,
  recursive: boolean,
  context: OperationContext,
): Value => {
  const root =
    context.cwd === null ? path.resolve(directory) : path.resolve(context.cwd, directory);

  try {
    if (!statSync(root).isDirectory()) {
      return { kind: 'data' };
    }
  } catch {
    // Listing-only source never needed the directory to exist at inspection time.
    // No concrete path is invented for a following operation.
    return { kind: 'data' };
  }

  const segments =
    pattern === undefined
      ? ['*']
      : pattern.split('/').filter((part) => part !== '.' && part !== '');

  if (pattern !== undefined && (path.posix.isAbsolute(pattern) || segments.length === 0)) {
    return failInspection('Path globs require a nonempty relative pattern.');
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
    results.add(target);

    if (results.size > 128) {
      failInspection('Directory matches exceed the bounded iteration limit.');
    }
  };

  const walk = (submitted: string, index: number, depth: number): void => {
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

    if (
      inspectLiteralSegment(segment, {
        submitted,
        absolute,
        last: index === segments.length - 1,
        add,
        descend: (target) => {
          walk(target, index + 1, depth + 1);
        },
      })
    ) {
      return;
    }

    let entries;

    try {
      entries = readdirSync(absolute, { withFileTypes: true });
    } catch {
      return failInspection('The directory listing could not be verified.');
    }

    entriesInspected += entries.length;

    if (entriesInspected > 4096) {
      failInspection('Directory entries exceed the inspection budget.');
    }

    if (segment === '**') {
      if (index === segments.length - 1) {
        add(submitted);
      } else {
        walk(submitted, index + 1, depth);
      }

      for (const entry of entries) {
        // Pathlib's recursive ** does not follow directory symlinks by default.
        if (entry.isDirectory() && !entry.isSymbolicLink()) {
          walk(path.posix.join(submitted, entry.name), index, depth + 1);
        }
      }

      return;
    }

    for (const entry of entries) {
      if (matcher?.match(entry.name) === true) {
        const target = path.posix.join(submitted, entry.name);

        if (index === segments.length - 1) {
          add(target);
        } else if (entry.isSymbolicLink()) {
          return failInspection('Glob traversal through a directory symlink is not inspected.');
        } else if (entry.isDirectory()) {
          walk(target, index + 1, depth + 1);
        }
      }
    }
  };

  walk(directory, 0, 0);

  return {
    kind: 'list',
    unordered: true,
    items: [...results].toSorted().map((target) => ({ kind: 'path', path: target })),
  };
};

export { listedPaths };
