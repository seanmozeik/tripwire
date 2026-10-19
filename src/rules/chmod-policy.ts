import { statSync } from 'node:fs';

import type { ShellInvocation, ShellWord } from '../lib/bash';
import { literalGlobPattern } from '../lib/bash/computed-words';
import { globCandidates, hasGlobCharacters } from '../lib/bash/glob-targets';
import { deny, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { modeEffect, type ModeEffect } from './chmod-mode';
import { homeDirectories } from './sensitive-writes';
import { checkShellWritePath } from './shell-write';
import { inDevTree, inWriteScope } from './write-scope';

interface ChmodArguments {
  readonly recursive: boolean;
  readonly mode: ShellWord | undefined;
  readonly targets: readonly ShellWord[];
  readonly unknownOption: string | null;
}

const SHORT_OPTIONS = /^-[RrfcvhHLP]+$/u;

const LONG_OPTIONS: ReadonlySet<string> = new Set([
  '--recursive',
  '--verbose',
  '--changes',
  '--silent',
  '--quiet',
]);

const SAFE_ALTERNATIVE =
  'Limit the change to files inside the project or a temporary directory and use a plain mode such as +x, 755, 644, or 600.';

const chmodDenial = (message: string): Decision => deny('chmod-unsafe', message);

const parseChmod = (words: readonly ShellWord[]): ChmodArguments => {
  let recursive = false;
  let separated = false;
  let mode: ShellWord | undefined;
  let unknownOption: string | null = null;
  const targets: ShellWord[] = [];

  for (const word of words) {
    const { value } = word;
    const option = !separated && word.kind === 'literal';

    if (!separated && value === '--') {
      separated = true;
    } else if (option && SHORT_OPTIONS.test(value)) {
      recursive ||= /[Rr]/u.test(value);
    } else if (option && value.startsWith('--')) {
      recursive ||= value === '--recursive';
      unknownOption ??= LONG_OPTIONS.has(value) ? null : value;
    } else if (mode === undefined) {
      mode = word;
    } else {
      targets.push(word);
    }
  }

  return { recursive, mode, targets, unknownOption };
};

const needsOwnerExecute = (target: string): boolean => {
  try {
    const stats = statSync(target);

    return stats.isDirectory() || (stats.mode & 0o111) !== 0;
  } catch {
    return false;
  }
};

// The home directory, any directory above it, and `/`: a mode change there reaches every file.
const isHomeOrAncestor = (target: string, home: string | undefined): boolean =>
  [...homeDirectories(), ...(home === undefined ? [] : [home])].some(
    (candidate) => target === '/' || target === candidate || candidate.startsWith(`${target}/`),
  );

// Narrowing a file to owner-only access (600, go-rwx) cannot expose or damage it, as long as the
// owner keeps read and write, and execute on a directory or an executable file.
const isNarrowing = (effect: ModeEffect, target: string): boolean =>
  effect.restrictive &&
  (effect.ownerBits === null || !needsOwnerExecute(target) || (effect.ownerBits & 1) !== 0);

const targetDecision = (
  target: string,
  effect: ModeEffect,
  recursive: boolean,
  seg: ShellInvocation,
): Decision | null => {
  const protectedTarget = checkShellWritePath(target);
  const inScope = inWriteScope(target, seg.cwd, seg.home) || inDevTree(target, seg.home);
  const reachesWidely = isHomeOrAncestor(target, seg.home);

  if (isNarrowing(effect, target) && !(recursive && (!inScope || reachesWidely))) {
    return null;
  }

  if (protectedTarget !== null) {
    return chmodDenial(
      `chmod would change the mode of a protected path (${target}). ${protectedTarget.message}`,
    );
  }

  if (recursive && (!inScope || reachesWidely)) {
    return chmodDenial(
      `Recursive chmod on ${target} reaches outside the project and temporary directories. Run it on a path inside the project, without -R elsewhere.`,
    );
  }

  if (recursive && effect.removesOwnerAccess) {
    return chmodDenial(
      'Recursive chmod that removes owner read access can lock the project out of its own files. Use a mode that keeps owner access, such as 755 or 644.',
    );
  }

  return !effect.executeOnly && !inScope
    ? chmodDenial(
        `chmod changes ${target}, which is outside the project, ~/dev and temporary directories. Only adding execute bits (+x) is allowed there.`,
      )
    : null;
};

const globPatternOf = (word: ShellWord, seg: ShellInvocation): string | null => {
  if (word.kind === 'dynamic') {
    return literalGlobPattern(word, seg.bindings);
  }

  return hasGlobCharacters(word.value) ? word.value : null;
};

// The directory before the first glob component decides the scope even when nothing matches.
const globTargets = (pattern: string, seg: ShellInvocation): string[] | null => {
  const components = pattern.split('/');
  const literalCount = components.findIndex((component) => hasGlobCharacters(component));

  const base = components.slice(0, literalCount).join('/');

  const baseResolved = resolvePhysicalPath(
    base === '' && pattern.startsWith('/') ? '/' : base || '.',
    seg.cwd,
  );

  const matches = globCandidates(pattern, seg.cwd, []);

  return baseResolved === null || matches === null
    ? null
    : [baseResolved, ...matches.map((match) => resolvePhysicalPath(match, null) ?? match)];
};

const chmodTargets = (word: ShellWord, seg: ShellInvocation): string[] | null => {
  const pattern = globPatternOf(word, seg);

  if (pattern !== null) {
    return globTargets(pattern, seg);
  }

  if (word.kind === 'dynamic') {
    return null;
  }

  const resolved = resolvePhysicalPath(word.value, seg.cwd);

  return resolved === null ? null : [resolved];
};

const targetsDecision = (
  targets: readonly ShellWord[],
  effect: ModeEffect,
  recursive: boolean,
  seg: ShellInvocation,
): Decision | null => {
  for (const word of targets) {
    const resolved = chmodTargets(word, seg);

    if (resolved === null) {
      return chmodDenial(`chmod target ${word.source} is unresolved. ${SAFE_ALTERNATIVE}`);
    }

    for (const target of resolved) {
      const decision = targetDecision(target, effect, recursive, seg);

      if (decision !== null) {
        return decision;
      }
    }
  }

  return null;
};

const modeDecision = (mode: string): Decision | ModeEffect => {
  const effect = modeEffect(mode);

  if (effect === null) {
    return chmodDenial(
      `chmod mode ${mode} is not a plain octal or symbolic mode. ${SAFE_ALTERNATIVE}`,
    );
  }

  if (effect.special) {
    return chmodDenial(
      'chmod must not set setuid, setgid, or sticky bits. Remove the s or t bit from the mode.',
    );
  }

  return effect.worldWritable
    ? chmodDenial(
        'chmod must not make files world-writable. Use 755 for directories and executables, 644 for files.',
      )
    : effect;
};

const chmodDecision = (seg: ShellInvocation): Decision | null => {
  const { mode, recursive, targets, unknownOption } = parseChmod(seg.words.slice(1));

  if (unknownOption !== null) {
    return chmodDenial(`chmod option ${unknownOption} is not inspected. ${SAFE_ALTERNATIVE}`);
  }

  if (mode === undefined) {
    return null;
  }

  if (mode.kind !== 'literal') {
    return chmodDenial(`chmod mode is computed. ${SAFE_ALTERNATIVE}`);
  }

  const effect = modeDecision(mode.value);

  if ('kind' in effect) {
    return effect;
  }

  return targetsDecision(targets, effect, recursive, seg);
};

export { chmodDecision, chmodDenial, chmodTargets, isHomeOrAncestor, modeDecision };
