import path from 'node:path';

import type { DirectoryContext } from '../working-directories';
import { checkTraversal } from './filesystem/traversal';
import { repositoryRead, type PrepareCommand } from './interpreter/repository-read';
import { failInspection } from './syntax';
import type { CodeEffect, CodeOperation, CodeRange } from './types';

interface OperationContext extends DirectoryContext {
  readonly range: CodeRange;
  readonly prepareCommand?: PrepareCommand | undefined;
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

const operationPaths = (operation: CodeEffect): readonly string[] => {
  if (operation.kind === 'transfer') {
    return [...operation.sources, operation.destination];
  }

  return 'path' in operation ? [operation.path] : [];
};

const recordOperation = (context: OperationContext, ...operations: readonly CodeEffect[]): void => {
  const count = context.cwdChoices?.length ?? 1;

  if (count === 0 || context.operations.length + operations.length * count > 4096) {
    return failInspection('Code exceeds the operation budget.');
  }

  for (const operation of operations) {
    if (context.cwdChoices === undefined) {
      recordAt(context, operation, context.cwd);
    } else {
      for (const cwd of context.cwdChoices) {
        recordAt(context, operation, cwd);
      }
    }
  }
};

const recordAt = (context: OperationContext, operation: CodeEffect, cwd: string | null): void => {
  if (cwd === null || operation.kind === 'transfer') {
    const paths = operationPaths(operation);

    if (
      cwd === null &&
      (paths.length === 0
        ? !repositoryRead(operation, context.prepareCommand)
        : paths.some((target) => !path.isAbsolute(target)))
    ) {
      return failInspection('An operation depends on an unresolved working directory.');
    }

    for (const target of paths) {
      checkTraversal(target, cwd);
    }
  } else if ('path' in operation) {
    checkTraversal(operation.path, cwd);
  }

  if (operation.kind === 'transfer' && operation.command === 'ln') {
    checkLinkTarget(cwd, operation.sources[0] ?? '', operation.destination);
  }

  context.operations.push({ ...operation, cwd });
};

// Explicit process calls retain their conservative mutation footprint. Unlike
// inline file APIs, these still go through full command policy evaluation.
const recordProcess = (
  context: OperationContext,
  argv: readonly string[],
  group: number,
  stdin?: string,
): void => {
  const [command] = argv;
  let mutations: readonly string[] | null = null;

  if (command === 'mv') {
    mutations = argv.slice(argv.indexOf('--') + 1);
  } else if (command === 'cp' || command === 'ln') {
    mutations = argv.slice(-1);
  }

  recordOperation(context, {
    kind: 'process',
    group,
    argv,
    mutations,
    range: context.range,
    ...(stdin !== undefined && { stdin }),
  });
};

export { recordOperation, recordProcess };

export type { OperationContext };
