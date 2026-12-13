// Match Python filename patterns without interpreting them as regular
// expressions or expanding shell braces. A question mark consumes one Unicode
// code point. A star retries only from its most recent match position.
type Test = (value: string) => boolean;

type Piece = Test | '*';

const sequence = (pattern: readonly Piece[], input: readonly string[]): boolean => {
  let part = 0;
  let at = 0;
  let star = -1;
  let restart = 0;

  while (at < input.length) {
    const current = pattern[part];

    if (current === '*') {
      star = part;
      restart = at;
      part += 1;
    } else if (current?.(input[at] ?? '') === true) {
      part += 1;
      at += 1;
    } else if (star >= 0) {
      part = star + 1;
      restart += 1;
      at = restart;
    } else {
      return false;
    }
  }

  while (pattern[part] === '*') {
    part += 1;
  }

  return part === pattern.length;
};

const code = (item: string): number => item.codePointAt(0) ?? -1;

const classTest = (body: readonly string[], negate: boolean): Test => {
  const singles = new Set<string>();
  const ranges: [number, number][] = [];

  let inverted = negate;

  for (let i = 0; i < body.length; i += 1) {
    const char = body[i] ?? '';
    const end = body[i + 2];

    const interval = body[i + 1] === '-' && end !== undefined;

    if (interval && code(char) > code(end)) {
      i += 2;
      // Python removes descending ranges before interpreting a leading !.
      // After removal a range such as !-c leaves the two literals - and c.
    } else if (char === '!' && !inverted && singles.size === 0 && ranges.length === 0) {
      inverted = true;

      if (interval) {
        singles.add('-');
        singles.add(end);
        i += 2;
      }
    } else if (interval) {
      ranges.push([code(char), code(end)]);
      i += 2;
    } else {
      singles.add(char);
    }
  }

  return (value) => {
    const point = code(value);

    return (
      inverted !== (singles.has(value) || ranges.some(([lo, hi]) => lo <= point && point <= hi))
    );
  };
};

const bracket = (chars: readonly string[], index: number) => {
  const negate = chars[index + 1] === '!';
  const start = index + (negate ? 2 : 1);
  const close = chars.indexOf(']', start + 1);

  if (close === -1) {
    return null;
  }

  return { end: close, test: classTest(chars.slice(start, close), negate) };
};

const filenamePattern = (segment: string): Test | null => {
  if (segment.length > 1024 || segment.includes('\0')) {
    return null;
  }

  if (!/[*?[]/u.test(segment)) {
    return (name) => segment === name;
  }

  if (segment.startsWith('*') && !/[*?[]/u.test(segment.slice(1))) {
    const suffix = segment.slice(1);

    return (name) => name.endsWith(suffix);
  }

  const chars = Array.from(segment);
  const pieces: Piece[] = [];

  for (let i = 0; i < chars.length; i += 1) {
    const char = chars[i];
    const choice = char === '[' ? bracket(chars, i) : null;

    if (choice !== null) {
      pieces.push(choice.test);
      i = choice.end;
    } else if (char === '*') {
      if (pieces.at(-1) !== '*') {
        pieces.push('*');
      }
    } else if (char === '?') {
      pieces.push(() => true);
    } else {
      pieces.push((value) => value === char);
    }
  }

  return (name) => sequence(pieces, Array.from(name));
};

interface ListingPattern {
  readonly recursive: boolean;
  readonly includeHidden?: boolean;
}

const pathPattern = (pattern: string, options: ListingPattern): Test | null => {
  if (pattern.length > 4096) {
    return null;
  }

  const parts: Piece[] = [];

  for (const segment of pattern.split('/')) {
    if (segment === '**' && options.recursive) {
      parts.push('*');
    } else {
      const match = filenamePattern(segment);

      if (match === null) {
        return null;
      }

      const hidden = options.includeHidden === true || segment.startsWith('.');
      parts.push((item) => (hidden || !item.startsWith('.')) && match(item));
    }
  }

  // This matcher is only used for credential probes. A recursive wildcard
  // conservatively includes hidden ancestors.
  return (target) => sequence(parts, target.split('/'));
};

export { filenamePattern, pathPattern };
