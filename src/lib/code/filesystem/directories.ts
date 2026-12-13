import path from 'node:path';

import {
  joinedDirectories,
  type DirectoryContext,
  type WorkingDirectory,
} from '../../working-directories';
import { explicitTargets } from '../evaluation/targets';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { resolveCodeDirectory } from './traversal';

const resolveDirectories = (
  value: Value | undefined,
  context: DirectoryContext,
  absolute = false,
): WorkingDirectory => {
  const targets = explicitTargets(value);

  const locations: (string | null)[] = [];

  for (const target of targets) {
    if (absolute && !path.isAbsolute(target)) {
      return failInspection('Code Mode needs an absolute working directory.');
    }

    if (target.length === 0 || target.includes('\0')) {
      return failInspection('A working directory needs a valid path.');
    }

    if (path.isAbsolute(target) || context.cwdChoices === undefined) {
      locations.push(resolveCodeDirectory(target, context.cwd));
    } else {
      for (const cwd of context.cwdChoices) {
        locations.push(resolveCodeDirectory(target, cwd));
      }
    }
  }

  return joinedDirectories(locations);
};

export { resolveDirectories };
