import { existsSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation, ShellWord } from '../lib/bash';
import { resolvePhysicalPath } from '../lib/path-physical';
import { containsCredentialTree } from './bulk-copy';
import { readProtect } from './read-protect';

// `git add` and `git mv` only stage or rename paths; neither can discard work.
// A computed operand is acceptable when it cannot be read as an option or as a
// Different subcommand: every word up to the subcommand is literal and every
// Computed word follows a literal `--`. Unguarded `$(cat <literal file>)` is
// Accepted for `git add` because the operand source is a fixed pathspec list.
//
// Three more conditions keep a computed pathspec from widening the effect:
// - no forced staging, which bulk-stages ignored files such as `.env`;
// - no global option that changes configuration, hooks, or the repository;
// - a computed list that is itself a protected file is never read.

const PATHSPEC_SUBCOMMANDS: ReadonlySet<string> = new Set(['add', 'mv']);

const LITERAL_CAT_SUBSTITUTION =
  /^"?\$\(\s*cat\s+(?:--\s+)?[A-Za-z0-9_@%+,:=./][A-Za-z0-9_@%+,:=./-]*\s*\)"?$/u;

// Global options that cannot run code, move the repository, or change configuration.
const HARMLESS_GLOBAL_OPTIONS: ReadonlySet<string> = new Set([
  '--no-pager',
  '-P',
  '-p',
  '--paginate',
  '--no-optional-locks',
  '--no-replace-objects',
  '--no-lazy-fetch',
  '--literal-pathspecs',
  '--glob-pathspecs',
  '--noglob-pathspecs',
  '--icase-pathspecs',
]);

// Substitutions that read a file: `$(cat file)`, `` `cat file` ``, and `$(< file)`.
const FILE_READ_SUBSTITUTION =
  /(?:\$\(|`)\s*(?:cat\s+(?:--\s+)?|<\s*)(?<file>"[^"]*"|'[^']*'|[^\s)`]+)\s*(?:\)|`)/gu;

const insideDirectory = (directory: string, parent: string): boolean =>
  directory === parent || directory.startsWith(parent === '/' ? '/' : `${parent}/`);

// `-C dir` is acceptable for the working tree under the current directory, or for another
// repository root that does not contain the home directory or its credential directories.
const repositoryDirectoryIsSafe = (seg: ShellInvocation, word: ShellWord | undefined): boolean => {
  if (word?.kind !== 'literal' || word.value === '' || seg.cwd === null) {
    return false;
  }

  const directory = resolvePhysicalPath(word.value, seg.cwd);
  const cwd = resolvePhysicalPath(seg.cwd, null);

  if (directory === null || cwd === null || containsCredentialTree(directory, seg.home)) {
    return false;
  }

  return insideDirectory(directory, cwd) || existsSync(path.join(directory, '.git'));
};

const globalOptionsAreSafe = (seg: ShellInvocation, subcommandIndex: number): boolean => {
  const words = seg.words.slice(1, subcommandIndex);

  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];

    if (word?.kind !== 'literal') {
      return false;
    }

    if (word.value === '-C') {
      index += 1;

      if (!repositoryDirectoryIsSafe(seg, words[index])) {
        return false;
      }
    } else if (!HARMLESS_GLOBAL_OPTIONS.has(word.value)) {
      return false;
    }
  }

  return true;
};

const isForceFlag = (value: string): boolean =>
  value === '--force' || (/^-[A-Za-z]+$/u.test(value) && value.includes('f'));

const fileOperandIsProtected = (seg: ShellInvocation, operand: string): boolean => {
  let value = operand.replace(/^(?<quote>["'])(?<inner>.*)\k<quote>$/u, '$<inner>');

  if (value === '~' || value.startsWith('~/')) {
    if (seg.home === undefined) {
      return true;
    }

    value = seg.home + value.slice(1);
  }

  value = value.replaceAll(
    /\$(?:\{(?<braced>[A-Za-z_]\w*)\}|(?<bare>[A-Za-z_]\w*))/gu,
    (reference: string, braced?: string, bare?: string) => {
      const binding = seg.bindings.get(braced ?? bare ?? '');

      return binding?.kind === 'literal' ? binding.value : reference;
    },
  );

  if (/[$`*?[]/u.test(value)) {
    return true;
  }

  const resolved = resolvePhysicalPath(value, seg.cwd);

  return resolved === null || readProtect({ file_path: resolved }).kind !== 'allow';
};

const computedSourcesAreReadable = (seg: ShellInvocation, subcommandIndex: number): boolean => {
  for (const word of seg.words.slice(subcommandIndex + 1)) {
    if (word.kind === 'dynamic') {
      for (const match of word.source.matchAll(FILE_READ_SUBSTITUTION)) {
        if (fileOperandIsProtected(seg, match.groups?.['file'] ?? '')) {
          return false;
        }
      }
    }
  }

  return true;
};

const pathspecFileOf = (words: readonly ShellWord[], index: number): string | undefined => {
  const value = words[index]?.value ?? '';

  return value.includes('=') ? value.slice(value.indexOf('=') + 1) : words[index + 1]?.value;
};

// Flags between the subcommand and the pathspecs. Forced staging reaches ignored files, and a
// pathspec file named by a flag is read like a computed list.
const flagsAreSafe = (seg: ShellInvocation, subcommandIndex: number): boolean => {
  const words = seg.words.slice(subcommandIndex + 1);

  for (const [index, word] of words.entries()) {
    if (word.value === '--') {
      return true;
    }

    if (word.kind === 'literal' && word.value.startsWith('-')) {
      if (isForceFlag(word.value)) {
        return false;
      }

      if (word.value.startsWith('--pathspec-from-file')) {
        const file = pathspecFileOf(words, index);

        if (file === undefined || fileOperandIsProtected(seg, file)) {
          return false;
        }
      }
    }
  }

  return true;
};

const computedPathspecsAreGuarded = (
  seg: ShellInvocation,
  subcommand: string,
  subcommandIndex: number,
): boolean => {
  if (
    !PATHSPEC_SUBCOMMANDS.has(subcommand) ||
    seg.words.slice(0, subcommandIndex + 1).some((word) => word.kind === 'dynamic') ||
    !globalOptionsAreSafe(seg, subcommandIndex) ||
    !flagsAreSafe(seg, subcommandIndex) ||
    !computedSourcesAreReadable(seg, subcommandIndex)
  ) {
    return false;
  }

  let separated = false;

  for (const word of seg.words.slice(subcommandIndex + 1)) {
    if (word.kind !== 'dynamic') {
      separated ||= word.value === '--';
    } else if (
      !separated &&
      !(subcommand === 'add' && LITERAL_CAT_SUBSTITUTION.test(word.source))
    ) {
      return false;
    }
  }

  return true;
};

const GUARD_HINT =
  'For `git add` and `git mv`, put a literal `--` before computed paths (`git add -- $(cat list)`), keep the subcommand and flags literal, or assign the path to a variable with a literal value. Forced staging (`-f`), global options other than `-C <repository>`, and computed lists read from protected files stay blocked.';

export { computedPathspecsAreGuarded, GUARD_HINT };
