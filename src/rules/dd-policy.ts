import path from 'node:path';

import type { ShellInvocation } from '../lib/bash';
import { deny, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { readProtect } from './read-protect';
import { checkShellWritePath } from './shell-write';
import { inWriteScope } from './write-scope';

// Standard streams and the null device are the only device outputs that dd may write.
const DEVICE_OUTPUT_ALLOWED = /^\/dev\/(?:null|stdout|stderr|stdin|tty|fd\/\d+)$/u;

// The dd command does not expand `~` itself, but a shell with `magic_equal_subst` does, so `of=~/x` is read
// as the home directory path.
const expandOperandTilde = (value: string, home: string | undefined): string => {
  if (!value.startsWith('~') || home === undefined) {
    return value;
  }

  return value === '~' || value.startsWith('~/') ? home + value.slice(1) : value;
};

const ddOperand = (seg: ShellInvocation, key: string): string | null => {
  const prefix = `${key}=`;
  const word = seg.words.slice(1).find((candidate) => candidate.value.startsWith(prefix));

  return word?.kind === 'literal'
    ? expandOperandTilde(word.value.slice(prefix.length), seg.home)
    : null;
};

// `/dev/./disk2` and `//dev/disk2` name the same device as `/dev/disk2`.
const lexicalOutput = (seg: ShellInvocation, output: string): string | null => {
  if (path.isAbsolute(output)) {
    return path.posix.normalize(output.replace(/^\/{2,}/u, '/'));
  }

  return seg.cwd === null ? null : path.resolve(seg.cwd, output);
};

const ddOutputDecision = (seg: ShellInvocation, output: string): Decision | null => {
  const lexical = lexicalOutput(seg, output);

  if (lexical === null) {
    return deny(
      'dd-unsafe-target',
      'dd output path is relative and the working directory is unknown. Use an absolute path.',
    );
  }

  if (DEVICE_OUTPUT_ALLOWED.test(lexical)) {
    return null;
  }

  const physical = resolvePhysicalPath(output, seg.cwd) ?? lexical;

  if (lexical.startsWith('/dev/') || physical.startsWith('/dev/')) {
    return deny(
      'dd-raw-device',
      `dd writing to ${lexical} can overwrite a device or system memory. Only /dev/null, /dev/stdout, /dev/stderr, /dev/tty, and /dev/fd/N are allowed. Refuse.`,
    );
  }

  const protectedTarget = checkShellWritePath(physical);

  if (protectedTarget !== null) {
    return deny(
      'dd-unsafe-target',
      `dd would overwrite a protected path. ${protectedTarget.message}`,
    );
  }

  return inWriteScope(physical, seg.cwd, seg.home)
    ? null
    : deny(
        'dd-unsafe-target',
        `dd writes to ${physical}, which is outside the project and temporary directories. Write inside the project or a temporary directory.`,
      );
};

const ddInputDecision = (seg: ShellInvocation, input: string): Decision | null => {
  const resolved = resolvePhysicalPath(input, seg.cwd);
  const read = resolved === null ? null : readProtect({ file_path: resolved });

  return read !== null && read.kind !== 'allow' ? read : null;
};

const ddDecision = (seg: ShellInvocation): Decision | null => {
  const output = ddOperand(seg, 'of');
  const input = ddOperand(seg, 'if');
  const outputDecision = output === null || output === '' ? null : ddOutputDecision(seg, output);

  if (outputDecision !== null) {
    return outputDecision;
  }

  return input === null || input === '' ? null : ddInputDecision(seg, input);
};

export { ddDecision };
