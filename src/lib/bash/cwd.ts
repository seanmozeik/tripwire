import { lstatSync, statSync, realpathSync } from 'node:fs';
import path from 'node:path';

import { directoryContext, joinedDirectories, type WorkingDirectory } from '../working-directories';
import type { ShellInvocation, ShellWord } from './types';
import { bindInheritedLiteral, type Environment } from './values';
import { skipHeadRenamingPrefix } from './wrappers';

const resolveShellPath = (target: string, cwd: string | null): string | null => {
  if (path.isAbsolute(target)) {
    return path.resolve(target);
  }

  return cwd === null ? null : path.resolve(cwd, target);
};

const isCreatedDirectory = (target: string, created: ReadonlySet<string>): boolean =>
  [...created].some((directory) => directory === target || directory.startsWith(`${target}/`));

// A directory that exists, or that an earlier `mkdir -p` in the same program
// made, is a known destination. An existing non-directory is never one.
const resolveDirectory = (
  target: ShellWord | undefined,
  cwd: string | null,
  created: ReadonlySet<string>,
): string | null => {
  if (target?.kind !== 'literal' || target.value === '-' || target.value === '') {
    return null;
  }

  const expanded = target.value;

  if (!path.isAbsolute(expanded) && cwd === null) {
    return null;
  }

  const resolved = resolveShellPath(expanded, cwd);

  if (resolved === null) {
    return null;
  }

  try {
    return statSync(resolved).isDirectory() ? resolved : null;
  } catch {
    return isCreatedDirectory(resolved, created) ? resolved : null;
  }
};

// `mkdir -p` fails when an existing component is a file or a dangling link.
const canCreateDirectory = (target: string): boolean => {
  let current = target;

  for (;;) {
    try {
      return statSync(current).isDirectory();
    } catch (error) {
      if (!(error instanceof Error) || !('code' in error) || error.code !== 'ENOENT') {
        return false;
      }
    }

    try {
      lstatSync(current);

      return false;
    } catch {
      // The component is missing. Check its parent.
    }

    const parent = path.dirname(current);

    if (parent === current) {
      return false;
    }

    current = parent;
  }
};

// Plain `mkdir` (without `-p`) succeeds when the direct parent exists (on disk
// or from an earlier `mkdir` in the same program) and the target is not a file.
const canCreateDirectDirectory = (target: string, created: ReadonlySet<string>): boolean => {
  const parent = path.dirname(target);

  if (parent === target) {
    return false;
  }

  let parentExists = isCreatedDirectory(parent, created);

  if (!parentExists) {
    try {
      parentExists = statSync(parent).isDirectory();
    } catch {
      parentExists = false;
    }
  }

  if (!parentExists) {
    return false;
  }

  try {
    return statSync(target).isDirectory();
  } catch (error) {
    if (!(error instanceof Error) || !('code' in error) || error.code !== 'ENOENT') {
      return false;
    }
  }

  try {
    lstatSync(target);

    return false;
  } catch {
    return true;
  }
};

// Returns the operands of `mkdir` along with whether `-p`/`--parents` was set,
// or null for unrecognized options or dynamic operands.
const mkdirOperands = (
  invocation: ShellInvocation,
): { readonly parents: boolean; readonly operands: readonly ShellWord[] } | null => {
  let parents = false;
  const operands: ShellWord[] = [];
  const words = invocation.words.slice(1);

  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];

    if (word?.kind !== 'literal') {
      return null;
    }

    const { value } = word;

    if (value === '--') {
      operands.push(...words.slice(index + 1));
      break;
    }

    if (value === '-m' || value === '--mode') {
      index += 1;
    } else if (value === '--parents' || /^-[pv]+$/u.test(value)) {
      parents ||= value === '--parents' || value.includes('p');
    } else if (value !== '--verbose' && !value.startsWith('--mode=')) {
      if (value.startsWith('-')) {
        return null;
      }

      operands.push(word);
    }
  }

  return operands.length > 0 ? { parents, operands } : null;
};

// Record literal `mkdir` targets so a later `cd` into one resolves. The
// policy rules still classify every path under the resulting working directory.
const recordCreatedDirectories = (invocation: ShellInvocation, environment: Environment): void => {
  if (invocation.head !== 'mkdir' || invocation.synthetic) {
    return;
  }

  const parsed = mkdirOperands(invocation);

  if (parsed === null) {
    return;
  }

  for (const operand of parsed.operands) {
    if (operand.kind === 'literal' && !operand.value.split('/').includes('..')) {
      const target = resolveShellPath(operand.value, invocation.cwd);

      if (
        target !== null &&
        (parsed.parents
          ? canCreateDirectory(target)
          : canCreateDirectDirectory(target, environment.createdDirectories))
      ) {
        environment.createdDirectories.add(target);
      }
    }
  }
};

const usesCdpath = (target: ShellWord, environment: Environment): boolean => {
  const cdpath = environment.bindings.get('CDPATH');

  return (
    cdpath !== undefined &&
    cdpath.value !== '' &&
    !path.isAbsolute(target.value) &&
    !['.', '..'].includes(target.value) &&
    !target.value.startsWith('./') &&
    !target.value.startsWith('../') &&
    !target.value.startsWith('~')
  );
};

const physicalDirectory = (target: string, cwd: string | null): string | null => {
  let current = path.isAbsolute(target) ? '/' : cwd;

  if (current === null || target.length === 0 || target.length > 4096) {
    return null;
  }

  // Resolve a directory link before applying a parent segment. Passing the
  // entire operand to path.resolve would first collapse the parent lexically.
  try {
    let parents = 0;

    for (const part of target.split('/')) {
      if (part === '..') {
        parents += 1;

        if (parents > 32) {
          return null;
        }

        current = path.dirname(realpathSync(current));
      } else if (part !== '' && part !== '.') {
        current = path.join(current, part);
      }
    }

    return statSync(current).isDirectory() ? realpathSync(current) : null;
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause) {
      return null;
    }

    throw cause;
  }
};

const setDirectory = (environment: Environment, state: WorkingDirectory): void => {
  const location = directoryContext(state);
  environment.cwd = location.cwd;
  environment.cwdChoices = location.cwdChoices;
};

const enterDirectory = (
  environment: Environment,
  target: ShellWord | undefined,
  physical = false,
): void => {
  if (target?.kind !== 'literal') {
    setDirectory(environment, null);

    return;
  }

  const bases = path.isAbsolute(target.value)
    ? [null]
    : (environment.cwdChoices ?? [environment.cwd]);

  const destinations = bases.map((cwd) =>
    physical
      ? physicalDirectory(target.value, cwd)
      : resolveDirectory(target, cwd, environment.createdDirectories),
  );

  setDirectory(environment, joinedDirectories(destinations));
};

const cdOperand = (
  args: readonly ShellWord[],
  environment: Environment,
): { target: ShellWord | undefined; physical: boolean } => {
  let physical = false;
  let index = 0;

  for (const word of args) {
    if (word.kind !== 'literal' || word.value === '-' || !word.value.startsWith('-')) {
      break;
    }

    index += 1;

    if (word.value === '--') {
      break;
    }

    if (!/^-[PL]+$/u.test(word.value)) {
      return { target: undefined, physical };
    }

    physical = word.value.endsWith('P');
  }

  if (args.length > index + 1) {
    return { target: undefined, physical };
  }

  let target = args[index] ?? environment.bindings.get('HOME');

  if (target?.kind === 'literal' && target.value === '-') {
    const previous = environment.bindings.get('OLDPWD');
    target = previous?.inherited === true ? previous : undefined;
  }

  return { target, physical };
};

const moveDirectory = (invocation: ShellInvocation, environment: Environment): void => {
  const args = invocation.words.slice(1);

  if (invocation.head === 'popd') {
    setDirectory(
      environment,
      args.length === 0 ? (environment.directoryStack.pop() ?? null) : null,
    );

    return;
  }

  if (invocation.head === 'pushd') {
    if (args.length === 0) {
      const previous = environment.directoryStack.pop() ?? null;
      environment.directoryStack.push(environment.cwd);
      setDirectory(environment, previous);

      return;
    }

    environment.directoryStack.push(environment.cwd);
  }

  const { target, physical } = cdOperand(args, environment);

  if (
    invocation.head === 'cd' &&
    target?.kind === 'dynamic' &&
    target.quoted &&
    target.candidates !== undefined
  ) {
    const { candidates } = target;

    if (
      candidates.length <= 8 &&
      candidates.every((value) => value.length > 0 && !value.startsWith('-'))
    ) {
      const locations = candidates.map((value) => {
        const word = { ...target, kind: 'literal' as const, value };
        const child = { ...environment };
        enterDirectory(child, usesCdpath(word, environment) ? undefined : word, physical);

        return child.cwdChoices ?? child.cwd;
      });

      setDirectory(environment, joinedDirectories(locations));

      return;
    }
  }

  if (target !== undefined && /^[+-]\d+$/u.test(target.value)) {
    setDirectory(environment, null);

    return;
  }

  const searched = target !== undefined && usesCdpath(target, environment);
  enterDirectory(environment, searched ? undefined : target, physical);
};

const changeDirectory = (invocation: ShellInvocation, environment: Environment): void => {
  if (['command', 'builtin'].includes(invocation.head)) {
    const words = invocation.words.slice(skipHeadRenamingPrefix(invocation));
    const [head] = words;

    if (head?.kind === 'literal' && ['cd', 'pushd', 'popd'].includes(head.value)) {
      changeDirectory({ ...invocation, head: head.value, words }, environment);
    }

    return;
  }

  if (!['cd', 'pushd', 'popd'].includes(invocation.head)) {
    return;
  }

  const previous = environment.cwd;
  const pwd = environment.bindings.get('PWD');
  moveDirectory(invocation, environment);

  if (environment.cwd !== null && pwd?.inherited === true && pwd.value === previous) {
    bindInheritedLiteral(environment, 'OLDPWD', previous);
  } else {
    environment.bindings.delete('OLDPWD');
  }

  if (environment.cwd === null) {
    environment.directoryStack = [];
    environment.bindings.delete('PWD');
  } else {
    bindInheritedLiteral(environment, 'PWD', environment.cwd);
  }
};

export {
  changeDirectory,
  enterDirectory,
  recordCreatedDirectories,
  resolveDirectory,
  resolveShellPath,
  setDirectory,
};
