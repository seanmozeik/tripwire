import { text } from '../data';
import type { Value } from '../types';
import { textValue } from '../values';

// JS string search has no captures. Measure the four substitutions that can
// change the output length before asking the runtime to build the result.
const replacementLength = (template: string, match: number) => {
  let fixed = template.length;
  let prefixes = 0;
  let suffixes = 0;

  for (const word of template.matchAll(/\$[$&`']/gu)) {
    fixed -= 2;

    if (word[0][1] === '$') {
      fixed += 1;
    } else if (word[0][1] === '&') {
      fixed += match;
    } else if (word[0][1] === '`') {
      prefixes += 1;
    } else {
      suffixes += 1;
    }
  }

  return (before: number, after: number): number => fixed + prefixes * before + suffixes * after;
};

const jsReplace = (source: string, before: string, after: string, all: boolean): Value => {
  const size = replacementLength(after, before.length);
  let from = 0;
  let length = 0;
  let templateWork = 0;
  let start = 0;

  while (from <= source.length) {
    const at = source.indexOf(before, from);

    if (at === -1) {
      break;
    }

    const end = at + before.length;
    length += at - start + size(at, source.length - end);

    // Empty searches with many match substitutions can yield zero output
    // while repeatedly scanning a large template.
    templateWork += after.length;

    if (length > 65_536 || templateWork > 1_048_576) {
      return text;
    }

    start = end;

    if (!all) {
      break;
    }

    from = before === '' ? at + 1 : end;
  }

  if (length + source.length - start > 65_536) {
    return text;
  }

  // String replacement syntax is intentional. The budget above includes
  // JS substitutions in the template for every literal match.
  const method = all ? 'replaceAll' : 'replace';

  return textValue(source[method](before, after));
};

const pythonReplace = (
  source: string,
  before: string,
  after: string,
  count: Value | undefined,
): Value => {
  let remaining = count?.kind === 'number' && count.value >= 0 ? count.value : Infinity;
  let start = 0;
  let from = 0;
  let result = '';

  while (remaining > 0 && from <= source.length) {
    const at = source.indexOf(before, from);

    if (at === -1) {
      break;
    }

    if (result.length + at - start + after.length > 65_536) {
      return text;
    }

    result += source.slice(start, at) + after;
    start = at + before.length;
    // Empty matches in Python advance one Unicode code point.
    from = before === '' ? at + ((source.codePointAt(at) ?? 0) > 0xff_ff ? 2 : 1) : start;
    remaining -= 1;
  }

  return textValue(result + source.slice(start));
};

const replacement = (
  source: string,
  name: string,
  args: readonly Value[],
  python: boolean,
): Value | null => {
  const [before, after, count] = args;

  if (
    before?.kind !== 'string' ||
    after?.kind !== 'string' ||
    !(args.length === 2 || (python && args.length === 3 && count?.kind === 'number'))
  ) {
    return null;
  }

  return python
    ? pythonReplace(source, before.value, after.value, count)
    : jsReplace(source, before.value, after.value, name === 'replaceAll');
};

export { replacement };
