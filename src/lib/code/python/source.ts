// Lezer's string tokenizer treats a backslash before a brace as an escape, even in
// raw f-strings. Python always parses that brace. Replace only the literal-text
// backslash with a space for parsing; all source ranges and submitted text stay
// unchanged. Replacement expressions, nested strings, and comments are scanned
// separately so no executable source can disappear into string content.
const normalizePythonStrings = (source: string, reject: (message: string) => never): string => {
  if (!/[fF][rR]?["']/u.test(source)) {
    return source;
  }

  const result = source.split('');
  let depth = 0;

  const quoted = (at: number): { start: number; format: boolean } | null => {
    const match = /^(?:(?<prefix>[rRuUbBfF]{1,2}))?(?<quote>["'])/u.exec(source.slice(at, at + 3));

    if (match === null) {
      return null;
    }

    return {
      start: at + (match.groups?.['prefix']?.length ?? 0),
      format: /f/iu.test(match.groups?.['prefix'] ?? ''),
    };
  };

  const string = (start: number, format: boolean): number => {
    const quote = source[start] ?? '';
    const delimiter = source.startsWith(quote.repeat(3), start) ? quote.repeat(3) : quote;
    let at = start + delimiter.length;

    while (at < source.length) {
      if (source.startsWith(delimiter, at)) {
        return at + delimiter.length;
      }

      const char = source[at];
      const next = source[at + 1];

      if (char === '\\') {
        if (format && (next === '{' || next === '}')) {
          result[at] = ' ';
          at += 1;
        } else {
          at += 2;
        }
      } else if (format && char === '{') {
        at = next === '{' ? at + 2 : replacement(at + 1);
      } else if (format && char === '}') {
        if (next !== '}') {
          return reject('Unmatched closing brace in formatted string.');
        }

        at += 2;
      } else {
        at += 1;
      }
    }

    return at;
  };

  const specification = (start: number): number => {
    let at = start;

    while (at < source.length) {
      if (source[at] === '{') {
        at = replacement(at + 1);
      } else if (source[at] === '}') {
        return at + 1;
      } else {
        at += 1;
      }
    }

    return at;
  };

  const replacement = (start: number): number => {
    depth += 1;

    if (depth > 80) {
      return reject('Formatted strings exceed the inspection depth.');
    }

    const brackets: string[] = [];
    let at = start;

    while (at < source.length) {
      const char = source[at] ?? '';
      const literal = quoted(at);

      if (literal !== null) {
        at = string(literal.start, literal.format);
      } else if (char === '#') {
        const newline = source.indexOf('\n', at);
        at = newline === -1 ? source.length : newline;
      } else if ('([{'.includes(char)) {
        brackets.push(char);
        at += 1;
      } else if (char === '}' && brackets.length === 0) {
        depth -= 1;

        return at + 1;
      } else if (char === ':' && brackets.length === 0) {
        const end = specification(at + 1);
        depth -= 1;

        return end;
      } else if (')]}'.includes(char)) {
        brackets.pop();
        at += 1;
      } else if (/[\p{L}_]/u.test(char)) {
        at += 1;

        while (/[\p{L}\p{N}_]/u.test(source[at] ?? '')) {
          at += 1;
        }
      } else {
        at += 1;
      }
    }

    depth -= 1;

    return at;
  };

  let at = 0;

  while (at < source.length) {
    const literal = quoted(at);
    const char = source[at] ?? '';

    if (literal !== null) {
      at = string(literal.start, literal.format);
    } else if (char === '#') {
      const newline = source.indexOf('\n', at);
      at = newline === -1 ? source.length : newline;
    } else if (/[\p{L}_]/u.test(char)) {
      at += 1;

      while (/[\p{L}\p{N}_]/u.test(source[at] ?? '')) {
        at += 1;
      }
    } else {
      at += 1;
    }
  }

  return result.join('');
};

export { normalizePythonStrings };
