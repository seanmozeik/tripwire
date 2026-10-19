import { statSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation, ShellProgram, ShellWord } from '../../lib/bash';
import { resolveShellPath } from '../../lib/bash/cwd';
import { resolvePhysicalPath } from '../../lib/path-physical';
import { parseTarArguments } from '../tar-arguments';
import { inTempRoots, physicalTempRoots, within } from '../write-scope';
import { hasLongOption, hasShortOption, operandWords, optionValues } from './option-words';

// Links and unknown-content copies that an earlier command of the same program creates. A path
// below one is not what it seems when the policy reads the file system before the program runs:
//
// - An alias maps a link that does not exist yet to the path it will lead to.
// - A hazard is a temporary directory that received an archive, a copy tree, or a link of unknown
//   target. A temporary path below it can hold a link out of the temporary tree.

interface Alias {
  readonly target: string;
  /** A move replaces the data at the new name; a write there no longer reaches the old path. */
  readonly kind: 'link' | 'move';
}

interface LinkContext {
  readonly aliases: ReadonlyMap<string, Alias>;
  readonly hazards: readonly string[];
}

const EMPTY_LINKS: LinkContext = { aliases: new Map(), hazards: [] };

const isLiteral = (word: ShellWord): boolean => word.kind === 'literal';

const resolveLinkPath = (text: string, cwd: string | null): string | null => {
  const lexical = resolveShellPath(text, cwd);

  if (lexical === null) {
    return null;
  }

  const parent = resolvePhysicalPath(path.dirname(lexical), null) ?? path.dirname(lexical);

  return path.join(parent, path.basename(lexical));
};

const isDirectoryPath = (text: string, resolved: string): boolean => {
  if (text.endsWith('/')) {
    return true;
  }

  try {
    return statSync(resolved).isDirectory();
  } catch {
    return false;
  }
};

interface LinkPair {
  readonly link: string;
  readonly target: string;
}

const LINK_VALUE_SHORT: Readonly<Record<string, string>> = { ln: 'tS', cp: 't', install: 'mogtSl' };

// `ln [-s] TARGET... LINK`, `cp -s`, and `install -l` all create LINK (or LINK/name) for each TARGET.
const linkOperands = (seg: ShellInvocation): readonly ShellWord[] =>
  operandWords(seg.words.slice(1), {
    valueShort: LINK_VALUE_SHORT[seg.head] ?? '',
    valueLong: ['--target-directory', '--suffix'],
  });

interface ParsedLinks {
  readonly pairs: readonly LinkPair[];
  /** Some operand is computed, so the new link has an unknown name or target. */
  readonly unknown: readonly string[];
}

const linkPairs = (seg: ShellInvocation, symbolic: boolean): ParsedLinks => {
  const words = seg.words.slice(1);
  const [explicit] = optionValues(words, 't', ['--target-directory']);
  const operands = linkOperands(seg);

  const destination = explicit ?? operands.at(-1);
  const sources = explicit === undefined ? operands.slice(0, -1) : operands;
  const pairs: LinkPair[] = [];
  const unknown: string[] = [];

  if (destination === undefined || sources.length === 0) {
    return { pairs, unknown };
  }

  const resolved = isLiteral(destination) ? resolveLinkPath(destination.value, seg.cwd) : null;

  for (const source of sources) {
    if (resolved === null) {
      break;
    }

    if (isLiteral(source)) {
      const directory =
        explicit !== undefined ||
        sources.length > 1 ||
        isDirectoryPath(destination.value, resolved);

      const link = directory ? path.join(resolved, path.basename(source.value)) : resolved;
      const base = symbolic ? path.dirname(link) : (seg.cwd ?? '/');

      pairs.push({ link, target: path.resolve(base, source.value) });
    } else {
      unknown.push(resolved);
    }
  }

  return { pairs, unknown };
};

const linkMode = (seg: ShellInvocation): 'symbolic' | 'hard' | null => {
  const words = seg.words.slice(1);

  if (seg.head === 'ln' || seg.head === 'link') {
    return seg.head === 'link' ||
      !(hasShortOption(words, 's') || hasLongOption(words, ['--symbolic']))
      ? 'hard'
      : 'symbolic';
  }

  if (seg.head === 'cp') {
    if (hasShortOption(words, 's') || hasLongOption(words, ['--symbolic-link'])) {
      return 'symbolic';
    }

    return hasShortOption(words, 'l') || hasLongOption(words, ['--link']) ? 'hard' : null;
  }

  return seg.head === 'install' && hasShortOption(words, 'l') ? 'symbolic' : null;
};

const isExtracting = (seg: ShellInvocation): boolean => {
  const [first] = seg.args;

  return (
    seg.flags.some((flag) => /^-[A-Za-z]*[xr]|^--(?:extract|get|append)/u.test(flag)) ||
    (first !== undefined && /^[A-Za-z]*[xr][A-Za-z]*$/u.test(first))
  );
};

const lastOperand = (seg: ShellInvocation): ShellWord | undefined =>
  operandWords(seg.words.slice(1)).at(-1);

const cwdOrNull = (seg: ShellInvocation): string | null => seg.cwd;

const lastLiteralPath = (seg: ShellInvocation): string | null => {
  const last = lastOperand(seg);

  return last !== undefined && isLiteral(last) ? resolveLinkPath(last.value, seg.cwd) : null;
};

const archiveDestination = (seg: ShellInvocation): string | null => {
  const words = seg.words.slice(1);

  if (seg.head === 'tar' || seg.head === 'bsdtar') {
    const { directory } = parseTarArguments(words);

    if (!isExtracting(seg)) {
      return null;
    }

    return directory === null ? cwdOrNull(seg) : resolveLinkPath(directory, seg.cwd);
  }

  const [destination] = optionValues(words, seg.head === 'unzip' ? 'd' : 'o', []);

  return destination === undefined ? cwdOrNull(seg) : resolveLinkPath(destination.value, seg.cwd);
};

const COPY_HEADS: ReadonlySet<string> = new Set(['rsync', 'ditto', 'pax', 'cpio', 'mount']);
const ARCHIVE_HEADS: ReadonlySet<string> = new Set(['tar', 'bsdtar', 'unzip', '7z', '7za', '7zz']);

// The directory that an unknown-content command fills, or null when it fills none.
const hazardDestination = (seg: ShellInvocation): string | null => {
  if (COPY_HEADS.has(seg.head) || seg.head.startsWith('mount_')) {
    return lastLiteralPath(seg);
  }

  if (ARCHIVE_HEADS.has(seg.head)) {
    return archiveDestination(seg);
  }

  if (seg.head === 'hdiutil') {
    const [mountpoint] = optionValues(seg.words.slice(1), '', ['-mountpoint']);

    return mountpoint === undefined ? null : resolveLinkPath(mountpoint.value, seg.cwd);
  }

  return null;
};

const isTempScoped = (directory: string): boolean =>
  inTempRoots(directory) || physicalTempRoots().some((root) => within(directory, root));

const addAlias = (
  aliases: Map<string, Alias>,
  link: string,
  target: string,
  kind: Alias['kind'],
): void => {
  aliases.set(link, { target, kind });
};

const recordMove = (seg: ShellInvocation, aliases: Map<string, Alias>): string[] => {
  const operands = operandWords(seg.words.slice(1), {
    valueShort: 't',
    valueLong: ['--target-directory'],
  });

  const destination = operands.at(-1);
  const unknown: string[] = [];

  if (destination === undefined || !isLiteral(destination) || operands.length < 2) {
    return unknown;
  }

  const resolved = resolveLinkPath(destination.value, seg.cwd);

  if (resolved === null) {
    return unknown;
  }

  const directory = operands.length > 2 || isDirectoryPath(destination.value, resolved);

  for (const source of operands.slice(0, -1)) {
    const from = isLiteral(source) ? resolveShellPath(source.value, seg.cwd) : null;

    if (from === null) {
      unknown.push(resolved);
    } else if (!inTempRoots(from)) {
      addAlias(
        aliases,
        directory ? path.join(resolved, path.basename(from)) : resolved,
        from,
        'move',
      );
    }
  }

  return unknown;
};

/** Links and fill-in directories that commands of `program` create, in any order. */
const collectLinks = (program: ShellProgram): LinkContext => {
  const aliases = new Map<string, Alias>();
  const hazards = new Set<string>();

  for (const seg of program.invocations) {
    const mode = linkMode(seg);
    const unknown: string[] = [];

    if (mode !== null) {
      const parsed = linkPairs(seg, mode === 'symbolic');

      for (const { link, target } of parsed.pairs) {
        addAlias(aliases, link, target, 'link');
      }

      unknown.push(...parsed.unknown);
    } else if (seg.head === 'mv') {
      unknown.push(...recordMove(seg, aliases));
    } else {
      const destination = hazardDestination(seg);

      if (destination !== null) {
        unknown.push(destination);
      }
    }

    for (const directory of unknown) {
      if (isTempScoped(directory)) {
        hazards.add(directory);
        hazards.add(resolvePhysicalPath(directory, null) ?? directory);
      }
    }
  }

  return { aliases, hazards: [...hazards] };
};

/** The paths that `candidate` stands for through links made earlier in the program. */
const throughAliases = (
  candidate: string,
  context: LinkContext,
  kinds: readonly Alias['kind'][] = ['link', 'move'],
): string[] => {
  const rewritten: string[] = [];
  const kindSet = new Set(kinds);

  for (const [link, alias] of context.aliases) {
    if (kindSet.has(alias.kind) && within(link, candidate)) {
      rewritten.push(`${alias.target}${candidate.slice(link.length)}`);
    }
  }

  return rewritten;
};

/** True when a temporary path lies strictly below a directory that took in unknown content. */
const belowHazard = (candidate: string, context: LinkContext): boolean =>
  context.hazards.some((hazard) => candidate !== hazard && within(hazard, candidate));

export { belowHazard, collectLinks, EMPTY_LINKS, linkMode, linkPairs, throughAliases };

export type { Alias, LinkContext };
