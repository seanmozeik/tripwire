import { homedir } from 'node:os';
import path from 'node:path';

import { text } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue, valueString } from '../values';

const filesystemValueCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'Bun.stdin.text') {
    if (args.length !== 0) {
      return failInspection('Bun stdin text accepts no arguments.');
    }

    return text;
  }

  if (name !== 'os.path.expanduser') {
    return null;
  }

  if (args.length !== 1) {
    return failInspection('Home expansion needs one literal path.');
  }

  const target = valueString(args[0]);

  if (!target.startsWith('~')) {
    return textValue(target);
  }

  if (target !== '~' && !target.startsWith('~/')) {
    return failInspection('Another user home directory cannot be resolved statically.');
  }

  return textValue(target === '~' ? homedir() : path.posix.join(homedir(), target.slice(2)));
};

export { filesystemValueCall };
