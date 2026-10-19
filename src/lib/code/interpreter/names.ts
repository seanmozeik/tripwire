import path from 'node:path';

import type { CodeLanguage } from '../types';

type RuntimeFamily = 'bun' | 'deno' | 'node' | 'python' | 'ts-node' | 'tsx';

// Mac file systems ignore case, so `Python3` and `NODE` start the same programs as their
// lower-case names. Version suffixes, free-threaded and windowed variants, and the `.exe` suffix
// name the same interpreter. Everything is matched on the lower-cased base name.
const baseName = (head: string): string => {
  const name = path.posix.basename(head).toLowerCase();

  return name.replace(/\.(?:exe|cmd|bat)$/u, '');
};

const PYTHON_NAME = /^(?:python|pypy|ipython)[0-9.]*(?:[twdm]|-?\d+)*$/u;
const NODE_NAME = /^(?:node|nodejs)(?:-?v?[0-9][0-9.]*)?$/u;
const TS_NODE_NAME = /^ts-node(?:-esm|-cjs|-script|-transpile-only)?$/u;

const runtimeFamily = (head: string): RuntimeFamily | null => {
  const name = baseName(head);

  if (PYTHON_NAME.test(name)) {
    return 'python';
  }

  if (NODE_NAME.test(name)) {
    return 'node';
  }

  if (TS_NODE_NAME.test(name)) {
    return 'ts-node';
  }

  return name === 'bun' || name === 'deno' || name === 'tsx' ? name : null;
};

const familyLanguage = (family: RuntimeFamily): CodeLanguage => {
  if (family === 'python') {
    return 'python';
  }

  return family === 'node' ? 'javascript' : 'typescript';
};

// The canonical command name for non-interpreter launchers (`mise`, `uv`, `npx`, ...). Interpreter
// names collapse to their family name. `bunx` is `bun x`; `uvx` is `uv tool run`.
const commandName = (head: string): string => {
  const family = runtimeFamily(head);

  return family ?? baseName(head);
};

export { baseName, commandName, familyLanguage, runtimeFamily, type RuntimeFamily };

// Programs that run another program. The shell layer matches these names case-sensitively, so
// `Mise exec -- python3 -c ...` or `Env python3 -c ...` would reach the interpreter without being
// unwrapped on a case-insensitive file system. A capitalized spelling is refused.
const LAUNCHER_NAMES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'ash',
  'fish',
  'command',
  'builtin',
  'exec',
  'env',
  'time',
  'nohup',
  'setsid',
  'nice',
  'ionice',
  'chronic',
  'stdbuf',
  'unbuffer',
  'taskset',
  'sudo',
  'doas',
  'xargs',
  'parallel',
  'watch',
  'arch',
  'xcrun',
  'pkexec',
  'sandbox-exec',
  'unshare',
  'nsenter',
  'timeout',
  'mise',
  'uv',
  'uvx',
  'direnv',
  'dotenv',
  'op',
  'doppler',
  'infisical',
  'aws-vault',
  'nix',
  'nix-shell',
  'devbox',
  'pixi',
  'pdm',
  'hatch',
  'conda',
  'fnm',
  'asdf',
  'nvm',
  'rbenv',
  'pyenv',
  'volta',
  'corepack',
  'busybox',
  'toybox',
  'poetry',
  'pipenv',
  'pipx',
  'npx',
  'pnpx',
  'bunx',
  'npm',
  'pnpm',
  'yarn',
]);

// The lower-case launcher name when the head is spelled with capitals, otherwise null.
const capitalizedLauncher = (head: string): string | null => {
  const base = path.posix.basename(head);

  return base !== base.toLowerCase() && LAUNCHER_NAMES.has(baseName(head)) ? baseName(head) : null;
};

const isKnownLauncher = (head: string): boolean => LAUNCHER_NAMES.has(baseName(head));

export { capitalizedLauncher, isKnownLauncher };
