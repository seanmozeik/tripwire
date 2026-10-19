import { SEGMENT_PLACEHOLDER } from '../lib/bash/values';
import type { Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { PROTECTED_COMPONENT_NAMES } from './protected-names';
import { checkShellWritePath } from './shell-write';
import { dynamicTargetDenial } from './write/dynamic-target';
import { EMPTY_LINKS, type LinkContext } from './write/link-context';

// A guessed segment is the output of a command such as `basename`. It is not trusted to be one
// path component: `basename /` prints `/`, and an empty result removes the segment. So each
// placeholder may expand to an empty string, a slash, a filler, or any text that completes a
// protected name next to its literal neighbours.
const KEY_SUFFIXES = ['.pem', '.key', '.p12', '.pfx'] as const;
const ENV_FAMILY = ['.env', '.dev.vars'] as const;
// A diff or log named after a file is output, not a secret, even when the file is `.env`.
const OUTPUT_SUFFIXES = ['.diff', '.patch', '.log', '.txt', '.md', '.json', '.out', '.csv', '.bak'];
const MAX_PLACEHOLDERS = 4;
const EDGE_FILLS = ['', '/', 'x'] as const;

const segmentCandidates = (before: string, after: string): string[] => {
  const candidates = new Set<string>(EDGE_FILLS);
  const outputAfter = OUTPUT_SUFFIXES.some((suffix) => after.endsWith(suffix));

  for (const name of PROTECTED_COMPONENT_NAMES) {
    // A name that ends in an output suffix is a report about the file, not the file.
    const report = outputAfter && name.endsWith(after);

    if (
      !report &&
      name.startsWith(before) &&
      name.endsWith(after) &&
      name.length >= before.length + after.length
    ) {
      candidates.add(name.slice(before.length, name.length - after.length));
    }
  }

  for (const suffix of KEY_SUFFIXES) {
    if (after.endsWith(suffix)) {
      candidates.add('x');
    } else if (suffix.endsWith(after)) {
      candidates.add(`x${suffix.slice(0, suffix.length - after.length)}`);
    }
  }

  if (!outputAfter) {
    for (const name of ENV_FAMILY) {
      if (name.startsWith(before)) {
        candidates.add(name.slice(before.length));
      }
    }
  }

  return [...candidates];
};

const unresolvedWriteTarget = (template: string): Decision => dynamicTargetDenial(template);

const ambiguousComponent = (template: string): Decision =>
  dynamicTargetDenial(
    template,
    'A path component of this write target mixes several guessed parts, so it could spell a protected name. Compute one value for the whole file name, or put a literal separator between the guessed parts.',
  );

const neighbours = (marked: string, index: number): { before: string; after: string } => {
  const nextSlash = marked.indexOf('/', index);

  return {
    before: marked.slice(marked.lastIndexOf('/', index) + 1, index),
    after: marked.slice(index + 1, nextSlash === -1 ? marked.length : nextSlash),
  };
};

// Fill every other placeholder with each shape fill, then the focused one with each candidate.
const fillings = function* fillings(
  parts: readonly string[],
  focus: number,
): Generator<string, void, undefined> {
  const others = parts.length - 1 - 1;
  const total = EDGE_FILLS.length ** others;

  for (let combination = 0; combination < total; combination += 1) {
    let remainder = combination;
    let marked = parts[0] ?? '';

    for (let index = 0; index < parts.length - 1; index += 1) {
      let fill = SEGMENT_PLACEHOLDER;

      if (index !== focus) {
        fill = EDGE_FILLS[remainder % EDGE_FILLS.length] ?? 'x';
        remainder = Math.floor(remainder / EDGE_FILLS.length);
      }

      marked += fill + (parts[index + 1] ?? '');
    }

    yield marked;
  }
};

const checkOccurrence = (
  parts: readonly string[],
  focus: number,
  cwd: string | null,
  links: LinkContext,
): Decision | null => {
  for (const marked of fillings(parts, focus)) {
    const { before, after } = neighbours(marked, marked.indexOf(SEGMENT_PLACEHOLDER));

    for (const candidate of segmentCandidates(before, after)) {
      const target = resolvePhysicalPath(
        marked.replace(SEGMENT_PLACEHOLDER, () => candidate),
        cwd,
      );

      const decision =
        target === null
          ? unresolvedWriteTarget(parts.join(SEGMENT_PLACEHOLDER))
          : checkShellWritePath(target, links);

      if (decision !== null) {
        return decision;
      }
    }
  }

  return null;
};

// A template has path text with SEGMENT_PLACEHOLDER where a guessed segment goes. Allow one
// placeholder per path component, and check the path under every fill that could complete a
// protected name, including an empty fill and a slash.
const checkShellWriteTemplate = (
  template: string,
  cwd: string | null,
  links: LinkContext = EMPTY_LINKS,
): Decision | null => {
  const parts = template.split(SEGMENT_PLACEHOLDER);

  if (parts.length - 1 > MAX_PLACEHOLDERS) {
    return unresolvedWriteTarget(template);
  }

  if (template.split('/').some((component) => component.split(SEGMENT_PLACEHOLDER).length > 2)) {
    return ambiguousComponent(template);
  }

  for (let focus = 0; focus < parts.length - 1; focus += 1) {
    const decision = checkOccurrence(parts, focus, cwd, links);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

export { checkShellWriteTemplate };
