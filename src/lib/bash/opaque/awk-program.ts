// An awk program is judged on its code, not on its text. String literals, regex literals and
// comments are removed first, so a word or a `>` inside them never counts. What remains is checked
// for the constructs that run a command, read a file, write a file or load code.

const STD_STREAMS = />>?\s*["']\/dev\/(?:stderr|stdout)["']/gu;

// Words after which `/` starts a regex instead of dividing.
const REGEX_AFTER_WORD = new Set(['print', 'printf', 'return', 'in', 'case']);

const readString = (source: string, from: number): number => {
  let position = from + 1;

  while (position < source.length && source[position] !== '"') {
    position += source[position] === '\\' ? 2 : 1;
  }

  return position + 1;
};

const readRegex = (source: string, from: number): number => {
  let position = from + 1;
  let bracket = false;

  while (position < source.length) {
    const character = source[position];

    if (character === '\\') {
      position += 2;
    } else if (character === '/' && !bracket) {
      return position + 1;
    } else {
      bracket = character === '[' || (bracket && character !== ']');
      position += 1;
    }
  }

  return position;
};

const endsOperand = (code: string): boolean => {
  const last = code.trimEnd().at(-1) ?? '';

  if (/[)\]"/]/u.test(last)) {
    return true;
  }

  const word = /[A-Za-z_]\w*$/u.exec(code.trimEnd())?.[0];

  return /[\w$]/u.test(last) && !(word !== undefined && REGEX_AFTER_WORD.has(word));
};

/** The program with comments removed and each string or regex literal reduced to `""` or `//`. */
const awkCode = (source: string): string => {
  let code = '';
  let position = 0;

  while (position < source.length) {
    const character = source[position] ?? '';

    if (character === '"') {
      code += '""';
      position = readString(source, position);
    } else if (character === '#') {
      const end = source.indexOf('\n', position);
      position = end === -1 ? source.length : end;
    } else if (character === '/' && !endsOperand(code)) {
      code += '//';
      position = readRegex(source, position);
    } else {
      code += character;
      position += 1;
    }
  }

  return code;
};

const EXEC_OR_LOAD =
  /\bsystem\s*\(|\|&|@load|@include|\bENVIRON\b|\bPROCINFO\b|\bfflush\b|\bclose\s*\(/u;

// `cmd | getline` and `getline < file` read a command or a file. A plain `getline` or
// `getline var` reads the next input record.
const GETLINE_SOURCE =
  /\|\s*getline\b|\bgetline\b\s*(?:[A-Za-z_]\w*(?:\[[^\]]*\])?|\$\s*(?:\w+|\([^)]*\)))?\s*</u;

// A `print` or `printf` statement redirects when `>`, `>>` or `|` stands outside every
// parenthesis. `(a > b ? x : y)` is a comparison.
const printRedirects = (code: string): boolean => {
  for (const match of code.matchAll(/\bprintf?\b/gu)) {
    let depth = 0;
    let position = match.index + match[0].length;

    while (position < code.length) {
      const character = code[position] ?? '';

      if (character === '(' || character === '[') {
        depth += 1;
      } else if (character === ')' || character === ']') {
        depth -= 1;
      } else if (depth <= 0 && (character === ';' || character === '}' || character === '\n')) {
        break;
      } else if (depth <= 0 && character === '>') {
        return true;
      } else if (depth <= 0 && character === '|') {
        if (code[position + 1] !== '|') {
          return true;
        }

        position += 1;
      }

      position += 1;
    }
  }

  return false;
};

/** True when the program runs a command, reads or writes a file, or loads code. */
const awkProgramRisky = (source: string): boolean => {
  const code = awkCode(source.replaceAll(STD_STREAMS, ''));

  return EXEC_OR_LOAD.test(code) || GETLINE_SOURCE.test(code) || printRedirects(code);
};

export { awkProgramRisky };
