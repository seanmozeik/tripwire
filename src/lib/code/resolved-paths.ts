import { lstatSync, readlinkSync } from 'node:fs';
import path from 'node:path';

import { resolveWritePath } from '../path-resolution';
import { recordOperation, type OperationContext } from './operations';
import { failInspection } from './syntax';
import type { CodeOperation, Value } from './types';

const overlaps = (first: string, second: string): boolean =>
  first === second || first.startsWith(`${second}/`) || second.startsWith(`${first}/`);

const changedPaths = (operation: CodeOperation): readonly string[] | null => {
  if (operation.kind === 'process') {
    return operation.mutations;
  }

  if (operation.kind === 'transfer') {
    return operation.command === 'mv'
      ? [...operation.sources, operation.destination]
      : [operation.destination];
  }

  if (operation.kind === 'json-package') {
    return [];
  }

  return operation.kind === 'read' ||
    operation.kind === 'json-module' ||
    operation.kind === 'local-module'
    ? []
    : [operation.path];
};

const resolvePathCall = (
  submitted: string,
  method: string,
  args: readonly Value[],
  context: OperationContext,
): Value => {
  if (args.length > 0 || context.cwd === null) {
    return failInspection('Path resolution needs a known working directory and checked options.');
  }

  assertStablePath(submitted, context);
  const target = path.resolve(context.cwd, submitted);
  const actual = resolveWritePath(target);

  recordOperation(context, { kind: 'read', path: target, range: context.range });

  if (method === 'resolve') {
    return { kind: 'path', path: actual };
  }

  try {
    return { kind: 'path', path: readlinkSync(target) };
  } catch {
    return { kind: 'opaque-path' };
  }
};

const assertStablePath = (submitted: string, context: OperationContext): void => {
  if (context.cwd === null && !path.isAbsolute(submitted)) {
    return failInspection('Filesystem inspection needs a known working directory.');
  }

  const target =
    context.cwd === null ? path.resolve(submitted) : path.resolve(context.cwd, submitted);

  const actual = resolveWritePath(target);

  for (const operation of context.operations) {
    const affected = changedPaths(operation);

    if (
      affected === null ||
      affected.some((value) => {
        if (!path.isAbsolute(value) && operation.cwd === null) {
          return true;
        }

        const mutation =
          operation.cwd === null ? path.resolve(value) : path.resolve(operation.cwd, value);

        return overlaps(target, mutation) || overlaps(actual, resolveWritePath(mutation));
      })
    ) {
      return failInspection(
        'Earlier filesystem effects can change this resolved path. Use a literal destination that can be checked directly.',
      );
    }
  }
};

const validateListingSnapshots = (operations: readonly CodeOperation[]): void => {
  for (const operation of operations) {
    if (operation.kind === 'read' && operation.listing?.snapshot === true) {
      assertStableListing(operation.path, {
        cwd: operation.cwd,
        range: operation.range,
        operations: [...operations],
      });
    }
  }
};

// A content write to an existing regular file cannot create a new glob match or
// redirect a later path. Deletes, links, renames, new files and unknown processes can.
const contentOnlyWrite = (operation: CodeOperation): boolean => {
  if (operation.kind !== 'write' && operation.kind !== 'truncate') {
    return false;
  }

  if (operation.cwd === null && !path.isAbsolute(operation.path)) {
    return false;
  }

  try {
    const target =
      operation.cwd === null
        ? path.resolve(operation.path)
        : path.resolve(operation.cwd, operation.path);

    return lstatSync(target).isFile();
  } catch {
    return false;
  }
};

const assertStableListing = (submitted: string, context: OperationContext): void => {
  assertStablePath(submitted, {
    ...context,
    operations: context.operations.filter((operation) => !contentOnlyWrite(operation)),
  });
};

export { assertStableListing, assertStablePath, resolvePathCall, validateListingSnapshots };
