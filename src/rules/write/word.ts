import type { ShellWord } from '../../lib/bash';
import { globCandidates, hasGlobCharacters } from '../../lib/bash/glob-targets';
import type { Decision } from '../../lib/decision';
import { resolvePhysicalPath } from '../../lib/path-physical';
import { PROTECTED_COMPONENT_NAMES } from '../protected-names';
import { checkShellWritePath } from '../shell-write';
import { checkShellWriteTemplate } from '../shell-write-template';
import { dynamicTargetDenial } from './dynamic-target';
import { EMPTY_LINKS, type LinkContext } from './link-context';

// One word that names a file the shell will write. A glob can name any entry that exists now, or
// one that an earlier command creates, so the check covers the literal text, every matching
// directory entry, and every protected name the pattern could spell.

interface WriteWordOptions {
  readonly links?: LinkContext;
  /** The word becomes several arguments when unquoted, so a guessed segment is not one path. */
  readonly splitsIntoArguments?: boolean;
  /** Skip words whose value is unknown instead of denying them. */
  readonly lenient?: boolean;
}

const unresolved = (word: ShellWord): Decision => dynamicTargetDenial(word.source);

const checkGlobTarget = (
  word: ShellWord,
  cwd: string | null,
  links: LinkContext,
  existingOnly: boolean,
): Decision | null => {
  // A command that edits or removes files can only reach entries that exist. A redirect can
  // also create a new entry that the pattern spells.
  const candidates = globCandidates(word.value, cwd, existingOnly ? [] : PROTECTED_COMPONENT_NAMES);

  if (candidates === null) {
    return unresolved(word);
  }

  for (const candidate of [word.value, ...candidates]) {
    const target = resolvePhysicalPath(candidate, cwd);
    const decision = target === null ? unresolved(word) : checkShellWritePath(target, links);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

const checkWriteWord = (
  word: ShellWord,
  cwd: string | null,
  options: WriteWordOptions = {},
): Decision | null => {
  const links = options.links ?? EMPTY_LINKS;

  if (word.segmentTemplate !== undefined && (options.splitsIntoArguments !== true || word.quoted)) {
    return checkShellWriteTemplate(word.segmentTemplate, cwd, links);
  }

  if (word.kind === 'dynamic' || word.kind === 'background-pid') {
    return options.lenient === true ? null : unresolved(word);
  }

  if (word.kind === 'trusted-temp-path' && options.lenient === true) {
    return null;
  }

  if (hasGlobCharacters(word.value)) {
    return checkGlobTarget(word, cwd, links, options.lenient === true);
  }

  const target = resolvePhysicalPath(word.value, cwd);

  if (target === null) {
    return options.lenient === true &&
      !word.value.split('/').some((component) => isProtectedComponent(component))
      ? null
      : unresolved(word);
  }

  return checkShellWritePath(target, links);
};

const isProtectedComponent = (component: string): boolean =>
  PROTECTED_COMPONENT_NAMES.includes(component);

export { checkWriteWord };

export type { WriteWordOptions };
