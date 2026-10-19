import { readdirSync, realpathSync, statSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';

import type { ShellInvocation } from '../bash/types';
import { assertConfig } from './config';
import { configDirectory, configRoot, localNames } from './files';
import { MiseInspectionError } from './inspection-error';

const TRUST_FLAGS = new Set(['-q', '--quiet', '-y', '--yes', '-v', '--verbose']);

const CONFIG_FILE = /^(?:\.?mise(?:\.[\w-]+)?\.toml|config(?:\.[\w-]+)?\.toml|\.tool-versions)$/u;

const TEMPORARY_ROOTS = ['/tmp', '/private/tmp', '/var/tmp', '/private/var/tmp', '/var/folders'];

const variants = (target: string): string[] => {
  const names = [target];

  try {
    names.push(realpathSync(target));
  } catch {
    // A missing path cannot be trusted anyway.
  }

  return names;
};

// Trust is persistent and covers the whole directory later. A directory that is not a project
// root (the filesystem root, home or its parents, shared temporary roots) is never accepted.
const broadDirectory = (target: string): boolean => {
  const home = homedir();

  const roots = new Set([
    path.parse(target).root,
    ...TEMPORARY_ROOTS.flatMap((root) => variants(root)),
    ...variants(tmpdir()),
    ...variants(home),
  ]);

  const homes = variants(home);

  return variants(target).some(
    (name) =>
      roots.has(name) ||
      homes.some((candidate) => candidate.startsWith(`${name.replace(/\/$/u, '')}/`)),
  );
};

const directoryConfigFiles = (directory: string): string[] => {
  const names = new Set(localNames([]).map((name) => path.join(directory, name)));

  for (const sub of ['.config/mise', '.mise', 'mise']) {
    for (const name of configDirectory(path.join(directory, sub), [])) {
      names.add(name);
    }
  }

  for (const entry of readdirSync(directory)) {
    if (CONFIG_FILE.test(entry)) {
      names.add(path.join(directory, entry));
    }
  }

  return [...names];
};

// The same inert-config validator that `mise exec` startup inspection uses must accept every
// config file the trust command could cover.
const configsAreInert = (target: string, isDirectory: boolean): boolean => {
  const files = isDirectory ? directoryConfigFiles(target) : [target];
  const tools = new Set<string>();
  const idiomatic = new Set<string>();

  try {
    for (const filename of files) {
      assertConfig(
        filename,
        tools,
        configRoot(filename),
        path.basename(filename) === '.tool-versions',
        idiomatic,
      );
    }

    return true;
  } catch (cause) {
    if (cause instanceof MiseInspectionError) {
      return false;
    }

    throw cause;
  }
};

// `mise trust` records trust for config that later runs hooks and env directives. Accept it only
// for one literal project directory or config file whose current contents pass the inert-config
// validator. Program-level checks (earlier writes, MISE_* assignments) live in trust-program.ts.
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

    if (stats.isDirectory()) {
      return !broadDirectory(target) && configsAreInert(target, true);
    }

    return (
      stats.isFile() && CONFIG_FILE.test(path.basename(target)) && configsAreInert(target, false)
    );
  } catch {
    return false;
  }
};

export { miseTrustIsSafe };
