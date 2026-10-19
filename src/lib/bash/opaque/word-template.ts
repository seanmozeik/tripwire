// Reads the raw source of a shell word that holds expansions and returns its text with each
// expansion inside double quotes replaced by one marker character. An expansion outside quotes can
// split into several words or match files, so it gets a second marker for the caller to judge.

const SIMPLE_NAME = /^(?:[A-Za-z_][A-Za-z0-9_]*|\d+)$/u;
const ESCAPABLE_IN_DOUBLE = '$`"\\\n';

// Index after the `)` that closes the substitution that opens at `from`, or -1.
const closeParenthesis = (source: string, from: number): number => {
  let depth = 0;
  let position = from;

  while (position < source.length) {
    const character = source[position];

    if (character === '\\') {
      position += 1;
    } else if (character === "'") {
      const end = source.indexOf("'", position + 1);

      if (end === -1) {
        return -1;
      }

      position = end;
    } else if (character === '"') {
      position += 1;

      while (position < source.length && source[position] !== '"') {
        position += source[position] === '\\' ? 2 : 1;
      }
    } else if (character === '(') {
      depth += 1;
    } else if (character === ')') {
      depth -= 1;

      if (depth === 0) {
        return position + 1;
      }
    }

    position += 1;
  }

  return -1;
};

// Index after the expansion that starts at `from`, or -1 when it is not a plain value.
const expansionEnd = (source: string, from: number): number => {
  if (source[from] === '`') {
    const end = source.indexOf('`', from + 1);

    return end === -1 ? -1 : end + 1;
  }

  const next = source[from + 1] ?? '';

  if (next === '(') {
    return closeParenthesis(source, from + 1);
  }

  if (next === '{') {
    const end = source.indexOf('}', from);

    return end !== -1 && SIMPLE_NAME.test(source.slice(from + 2, end)) ? end + 1 : -1;
  }

  const name = /^(?:[A-Za-z_][A-Za-z0-9_]*|\d|[?$#!])/u.exec(source.slice(from + 1))?.[0];

  return name === undefined ? -1 : from + 1 + name.length;
};

interface Read {
  readonly text: string;
  readonly next: number;
}

const readDouble = (source: string, from: number, marker: string): Read | null => {
  let text = '';
  let position = from + 1;

  while (position < source.length && source[position] !== '"') {
    const character = source[position] ?? '';
    const following = source[position + 1] ?? '';

    if (character === '\\') {
      text += ESCAPABLE_IN_DOUBLE.includes(following)
        ? following.replace('\n', '')
        : `\\${following}`;
      position += 2;
    } else if (character === '$' || character === '`') {
      const end = expansionEnd(source, position);

      if (end === -1 && character === '`') {
        return null;
      }

      text += end === -1 ? character : marker;
      position = end === -1 ? position + 1 : end;
    } else {
      text += character;
      position += 1;
    }
  }

  return position >= source.length ? null : { text, next: position + 1 };
};

/** The word's text with a marker for each quoted expansion, or null when it cannot be read. */
const wordTemplate = (source: string, marker: string, unquotedMarker: string): string | null => {
  let text = '';
  let position = 0;

  while (position < source.length) {
    const character = source[position] ?? '';

    if (character === "'") {
      const end = source.indexOf("'", position + 1);

      if (end === -1) {
        return null;
      }

      text += source.slice(position + 1, end);
      position = end + 1;
    } else if (character === '"') {
      const read = readDouble(source, position, marker);

      if (read === null) {
        return null;
      }

      text += read.text;
      position = read.next;
    } else if (character === '\\') {
      text += source[position + 1] ?? '';
      position += 2;
    } else if (character === '$' || character === '`') {
      const end = expansionEnd(source, position);

      if (end === -1) {
        return null;
      }

      text += unquotedMarker;
      position = end;
    } else if ('*?[{~'.includes(character)) {
      return null;
    } else {
      text += character;
      position += 1;
    }
  }

  return text;
};

export { wordTemplate };
