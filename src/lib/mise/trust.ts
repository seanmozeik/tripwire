import { statSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation } from '../bash/types';

const TRUST_FLAGS = new Set(['-q', '--quiet', '-y', '--yes', '-v', '--verbose']);

const CONFIG_FILE = /^(?:\.?mise(?:\.[\w-]+)?\.toml|config(?:\.[\w-]+)?\.toml|\.tool-versions)$/u;

// `mise trust` records trust for one config. It does not execute that config, so an existing
// directory or config file is safe. Flags that widen the scope (`--all`, `--untrust`) are not.
const miseTrustIsSafe = (invocation: ShellInvocation, cwd: string | null): boolean => {
  if (invocation.head !== 'mise' || invocation.words[1]?.value !== 'trust') {
    return false;
  }

  const operands = invocation.words.slice(2).filter((word) => !TRUST_FLAGS.has(word.value));

  if (
    cwd === null ||
    operands.length > 1 ||
    operands.some((word) => word.kind !== 'literal' || word.value.startsWith('-')) ||
    invocation.words.slice(2).some((word) => word.kind !== 'literal')
  ) {
    return false;
  }

  const target = path.resolve(cwd, operands[0]?.value ?? '.');

  try {
    const stats = statSync(target);

    return stats.isDirectory() || (stats.isFile() && CONFIG_FILE.test(path.basename(target)));
  } catch {
    return false;
  }
};

export { miseTrustIsSafe };
