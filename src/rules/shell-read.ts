import { statSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation, ShellProgram, ShellWord } from '../lib/bash';
import { resolveShellPath } from '../lib/bash/cwd';
import { type Decision, allow, deny } from '../lib/decision';
import { classifyReadPath, type ReadClassification } from './read-protect';
import { readOperands } from './shell-read-operands';

// Deny Bash commands that read a file the Read tool refuses. The Read tool never sees `cat .env`,
// and the output scan only redacts what it can pattern-match. Metadata commands (`ls`, `stat`,
// `test`, `file`, `wc`, `fd`, `find`) are not readers and stay allowed.

const RULE = 'bash-read-protect';
const GLOB_CHARS = /[*?[]/u;
const MAX_EXPANSIONS = 256;
const MAX_GLOB_MATCHES = 10_000;

// Expand `{a,b}` lists the way the shell does. Sequences and nested unmatched braces stay as is.
const expandBraces = (text: string): string[] => {
  const open = text.indexOf('{');

  if (open === -1) {
    return [text];
  }

  let depth = 0;
  let close = -1;
  const commas: number[] = [];

  for (let index = open; index < text.length; index += 1) {
    const char = text[index];

    if (char === '{') {
      depth += 1;
    } else if (char === '}') {
      depth -= 1;

      if (depth === 0) {
        close = index;
        break;
      }
    } else if (char === ',' && depth === 1) {
      commas.push(index);
    }
  }

  if (close === -1 || commas.length === 0) {
    return [text];
  }

  const bounds = [open, ...commas, close];
  const prefix = text.slice(0, open);
  const suffix = text.slice(close + 1);
  const results: string[] = [];

  for (let index = 0; index < bounds.length - 1; index += 1) {
    const item = text.slice((bounds[index] ?? 0) + 1, bounds[index + 1]);

    for (const expanded of expandBraces(`${prefix}${item}${suffix}`)) {
      results.push(expanded);

      if (results.length > MAX_EXPANSIONS) {
        return results;
      }
    }
  }

  return results;
};

// A glob the analyzer could not expand (recursive, too many matches). List the real directory.
const scanGlob = (pattern: string, cwd: string | null): string[] => {
  const absolute = path.isAbsolute(pattern);

  if (pattern.includes('**') || (!absolute && cwd === null)) {
    return [];
  }

  const base = pattern.slice(pattern.lastIndexOf('/') + 1);
  const matches: string[] = [];

  try {
    const glob = new Bun.Glob(absolute ? pattern.slice(1) : pattern);

    for (const match of glob.scanSync({
      cwd: absolute ? '/' : (cwd ?? '/'),
      dot: base.startsWith('.'),
      onlyFiles: false,
    })) {
      matches.push(absolute ? `/${match}` : match);

      if (matches.length >= MAX_GLOB_MATCHES) {
        break;
      }
    }
  } catch {
    return [];
  }

  return matches;
};

const hasQuoting = (source: string): boolean => /["'\\$`]/u.test(source);

// A glob the analyzer expanded with dotfiles is not what the shell does: `*` skips hidden names.
const isHiddenGlobMatch = (word: ShellWord): boolean =>
  !word.quoted &&
  word.value !== word.source &&
  GLOB_CHARS.test(word.source) &&
  path.basename(word.value).startsWith('.') &&
  !path.basename(word.source).startsWith('.');

// Every path text a word can stand for, with relative text left relative.
const wordPaths = (word: ShellWord, cwd: string | null): string[] => {
  if (word.kind === 'background-pid') {
    return [];
  }

  if (word.kind !== 'dynamic') {
    if (isHiddenGlobMatch(word)) {
      return [];
    }

    // A redirect target is never expanded by the analyzer, so its glob is still in the text.
    return !word.quoted && word.value === word.source && GLOB_CHARS.test(word.value)
      ? [word.value, ...scanGlob(word.value, cwd)]
      : [word.value];
  }

  if (hasQuoting(word.source)) {
    return [];
  }

  return expandBraces(word.source).flatMap((candidate) =>
    GLOB_CHARS.test(candidate) ? scanGlob(candidate, cwd) : [candidate],
  );
};

// Directories whose contents the Read tool refuses without naming one file.
const DIRECTORY_PROBES: Readonly<Record<string, string>> = {
  '.aws': 'credentials',
  '.docker': 'config.json',
  '.kube': 'config',
};

const isDirectory = (target: string): boolean => {
  try {
    return statSync(target).isDirectory();
  } catch {
    return false;
  }
};

const classifyDirectory = (directory: string): ReadClassification | null => {
  const probe = DIRECTORY_PROBES[path.basename(directory).toLowerCase()];

  for (const name of ['x', ...(probe === undefined ? [] : [probe])]) {
    const found = classifyReadPath(path.join(directory, name));

    if (found !== null) {
      return found;
    }
  }

  return null;
};

type Aliases = ReadonlyMap<string, string>;

// `ln [-s] TARGET LINK` earlier in the same command makes LINK an alias that does not exist yet.
const collectAliases = (program: ShellProgram): Aliases => {
  const aliases = new Map<string, string>();

  for (const command of program.invocations) {
    const operands = command.words.slice(1).filter((word) => !word.value.startsWith('-'));
    const [target, link] = operands;
    const literal = command.words.every((word) => word.kind === 'literal');

    if (command.head === 'ln' && literal && operands.length === 2) {
      const linkPath = resolveShellPath(link?.value ?? '', command.cwd);

      if (linkPath !== null && target !== undefined) {
        aliases.set(linkPath, path.resolve(path.dirname(linkPath), target.value));
      }
    }
  }

  return aliases;
};

// Rewrite a path that goes through a link made earlier in the same command.
const throughAliases = (resolved: string, aliases: Aliases): string[] => {
  const rewritten: string[] = [];

  for (const [link, target] of aliases) {
    if (resolved === link || resolved.startsWith(`${link}/`)) {
      rewritten.push(`${target}${resolved.slice(link.length)}`);
    }
  }

  return rewritten;
};

const classifyResolved = (resolved: string, aliases: Aliases): ReadClassification | null => {
  for (const candidate of [resolved, ...throughAliases(resolved, aliases)]) {
    const found = classifyReadPath(candidate);

    if (found !== null) {
      return found;
    }

    if (isDirectory(candidate)) {
      const directory = classifyDirectory(candidate);

      if (directory !== null) {
        return directory;
      }
    }
  }

  return null;
};

const classifyWord = (
  word: ShellWord,
  cwd: string | null,
  aliases: Aliases,
): ReadClassification | null => {
  for (const text of wordPaths(word, cwd)) {
    if (text !== '' && text !== '-') {
      const found = classifyResolved(resolveShellPath(text, cwd) ?? text, aliases);

      if (found !== null) {
        return found;
      }
    }
  }

  return null;
};

const denial = (match: ReadClassification, how: string): Decision =>
  deny(
    RULE,
    `Refusing to read a ${match.label} through ${how}. ${match.message} Use \`ls -l\` or \`stat\` for metadata, ask the user to paste the value you need, or read a .env.example template.`,
  );

const checkInvocation = (command: ShellInvocation, aliases: Aliases): Decision | null => {
  for (const word of readOperands(command)) {
    const match = classifyWord(word, command.cwd, aliases);

    if (match !== null) {
      return denial(match, `\`${command.head}\``);
    }
  }

  return null;
};

const bashReadProtect = (program: ShellProgram): Decision => {
  const aliases = collectAliases(program);

  for (const redirect of program.redirects) {
    if (redirect.op === '<' || redirect.op === '<>') {
      const match = classifyWord(redirect.target, redirect.cwd, aliases);

      if (match !== null) {
        return denial(match, 'an input redirect (`<`)');
      }
    }
  }

  for (const command of program.invocations) {
    const decision = checkInvocation(command, aliases);

    if (decision !== null) {
      return decision;
    }
  }

  return allow(RULE);
};

export { bashReadProtect };
