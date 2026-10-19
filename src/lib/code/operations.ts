import path from 'node:path';

import { failInspection } from './syntax';
import type { CodeEffect, CodeOperation, CodeRange } from './types';

interface OperationContext {
  readonly cwd: string | null;
  readonly range: CodeRange;
  readonly operations: CodeOperation[];
}

// A link can point later writes anywhere, and the analyzer never sees the link when it checks
// a path under it. So a link may only point inside the directory that holds it, where a
// write through it stays in the tree the script already names.
const checkLinkTarget = (cwd: string | null, source: string, destination: string): void => {
  const link = cwd === null ? path.resolve(destination) : path.resolve(cwd, destination);
  const directory = path.dirname(link);
  const target = path.resolve(directory, source);

  if (target !== directory && !target.startsWith(`${directory}/`)) {
    return failInspection(
      'A symbolic link may point only inside the directory that holds it, because writes through it are not tracked.',
    );
  }
};

const recordOperation = (context: OperationContext, ...operations: readonly CodeEffect[]): void => {
  for (const operation of operations) {
    const { cwd } = context;

    if (cwd === null) {
      let paths: readonly string[] = [];

      if (operation.kind === 'transfer') {
        paths = [...operation.sources, operation.destination];
      } else if (operation.kind !== 'process' && operation.kind !== 'json-package') {
        paths = [operation.path];
      }

      if (paths.length === 0 || paths.some((target) => !path.isAbsolute(target))) {
        return failInspection('An operation depends on an unresolved working directory.');
      }
      // Absolute file operands retain null: they do not need a directory.
    }

    if (operation.kind === 'transfer' && operation.command === 'ln') {
      checkLinkTarget(cwd, operation.sources[0] ?? '', operation.destination);
    }

    context.operations.push({ ...operation, cwd });
  }
};

// Explicit process calls retain their conservative mutation footprint. Unlike
// inline file APIs, these still go through full command policy evaluation.
const recordProcess = (context: OperationContext, argv: readonly string[]): void => {
  const [command] = argv;
  let mutations: readonly string[] | null = null;

  if (command === 'mv') {
    mutations = argv.slice(argv.indexOf('--') + 1);
  } else if (command === 'cp' || command === 'ln') {
    mutations = argv.slice(-1);
  }

  recordOperation(context, { kind: 'process', argv, mutations, range: context.range });
};

export { recordOperation, recordProcess };

export type { OperationContext };
