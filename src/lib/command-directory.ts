import path from 'node:path';

import { checkTraversal } from './code/filesystem/traversal';
import { CodeInspectionError } from './code/syntax';

// An omitted native cwd inherits the hook process's directory. An explicit
// blank, invalid or conflicting host location carries no such guarantee.
const commandDirectory = (base: string | null, target?: string | null): string | null => {
  if (target === undefined) {
    return base;
  }

  if (
    typeof target !== 'string' ||
    target.length === 0 ||
    target.includes('\0') ||
    target.length > 4096
  ) {
    return null;
  }

  if (base === null && !path.isAbsolute(target)) {
    return null;
  }

  if (target.includes('..')) {
    try {
      checkTraversal(target, base);
    } catch (cause) {
      if (cause instanceof CodeInspectionError) {
        return null;
      }

      throw cause;
    }
  }

  return path.resolve(base ?? '/', target);
};

const hostDirectory = (primary: unknown, ...hints: readonly unknown[]): string | undefined => {
  const fields = [primary, ...hints].filter((hint) => hint !== undefined && hint !== null);
  const locations = new Set<string>();

  for (const hint of fields) {
    if (hint !== '') {
      if (typeof hint !== 'string') {
        return '';
      }

      const resolved = commandDirectory(null, hint);

      if (resolved === null) {
        return '';
      }

      locations.add(resolved);
    }
  }

  if (locations.size === 1) {
    return locations.values().next().value;
  }

  return fields.length > 0 ? '' : undefined;
};

export { commandDirectory, hostDirectory };
