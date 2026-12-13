import { STARTUP_VARIABLES } from '../interpreter-startup';
import type { ShellInvocation } from './types';

// Command names that a shell resolves to the same program as a canonical name. Rules match the
// canonical name, so `gdd`, `gln`, `DD`, and `Rm` get the checks of `dd`, `ln`, and `rm`. The
// default macOS file system ignores case, and Homebrew installs GNU tools with a `g` prefix.

const GNU_BASE: ReadonlySet<string> = new Set([
  'awk',
  'base64',
  'cat',
  'chgrp',
  'chmod',
  'chown',
  'comm',
  'cp',
  'csplit',
  'cut',
  'dd',
  'env',
  'find',
  'fmt',
  'fold',
  'grep',
  'head',
  'install',
  'join',
  'ln',
  'ls',
  'mkdir',
  'mkfifo',
  'mknod',
  'mv',
  'nl',
  'od',
  'paste',
  'pr',
  'rm',
  'rmdir',
  'sed',
  'shred',
  'sort',
  'split',
  'stat',
  'tac',
  'tail',
  'tar',
  'tee',
  'touch',
  'tr',
  'truncate',
  'uniq',
  'unlink',
  'wc',
  'xargs',
]);

const FOLDED: ReadonlySet<string> = new Set([
  ...GNU_BASE,
  'curl',
  'diskutil',
  'ditto',
  'git',
  'gpg',
  'hdiutil',
  'openssl',
  'perl',
  'rsync',
  'srm',
  'ssh-keygen',
  'trash',
  'unzip',
  'wget',
  'xattr',
  'xxd',
  'zip',
]);

/** The canonical command name for a base name, or the name itself when it is not a known alias. */
const canonicalHead = (name: string): string => {
  const lower = name.toLowerCase();

  if (FOLDED.has(lower)) {
    return lower;
  }

  return lower.startsWith('g') && GNU_BASE.has(lower.slice(1)) ? lower.slice(1) : name;
};

// A basename suffices for *applying* a restriction. Only a normal lookup or
// a system path can support a claim that the executable has no write effects.
const standardExecutable = (command: ShellInvocation): boolean => {
  const [word] = command.words;

  if (word?.kind !== 'literal') {
    return false;
  }

  const system = word.value === `/bin/${command.head}` || word.value === `/usr/bin/${command.head}`;

  if (
    !system &&
    word.value !== command.head &&
    !(GNU_BASE.has(command.head) && word.value === `g${command.head}`)
  ) {
    return false;
  }

  for (const [key, value] of command.bindings) {
    if (value.inherited !== true && (key === 'PATH' || STARTUP_VARIABLES.has(key))) {
      return false;
    }
  }

  return true;
};

export { canonicalHead, standardExecutable };
