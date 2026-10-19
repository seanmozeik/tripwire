// Perl inline code is judged on its code. String, regex, substitution and transliteration bodies
// are removed first, so a word such as `open` or `link` inside them never counts. A body that can
// run code is refused instead: the `e` flag of `s///`, a `(?{ })` block, or an interpolated
// `@{[ ... ]}` or `${\ ... }` expression.

const CLOSERS: Readonly<Record<string, string>> = { '(': ')', '[': ']', '{': '}', '<': '>' };

// Interpolation that runs code or dereferences a computed value.
const UNSAFE_INTERPOLATION = /@\{|\$\{(?!\^?\w+\})|@\$|\$\$[\w{]|\(\?\??\{/u;

const QUOTE_WORDS = new Set(['s', 'm', 'tr', 'y', 'qr', 'q', 'qq', 'qw']);

// Words after which `/` starts a match instead of dividing.
const MATCH_AFTER_WORD = new Set([
  'if',
  'unless',
  'and',
  'or',
  'not',
  'split',
  'grep',
  'while',
  'until',
  'print',
  'return',
  'when',
]);

interface Body {
  readonly text: string;
  readonly next: number;
}

// Reads a delimited body that starts after its opening delimiter. Bracket pairs nest.
const readBody = (source: string, from: number, open: string): Body | null => {
  const close = CLOSERS[open] ?? open;
  let depth = 1;
  let position = from;

  while (position < source.length) {
    const character = source[position];

    if (character === '\\') {
      position += 2;
    } else {
      if (close !== open && character === open) {
        depth += 1;
      } else if (character === close) {
        depth -= 1;
      }

      if (depth === 0) {
        return { text: source.slice(from, position), next: position + 1 };
      }

      position += 1;
    }
  }

  return null;
};

const withoutEscapes = (text: string): string => text.replaceAll(/\\./gsu, '');

const interpolates = (text: string, delimiter: string): boolean =>
  delimiter !== "'" && UNSAFE_INTERPOLATION.test(withoutEscapes(text));

const readFlags = (source: string, from: number): { flags: string; next: number } => {
  const flags = /^[A-Za-z]*/u.exec(source.slice(from))?.[0] ?? '';

  return { flags, next: from + flags.length };
};

interface Quote {
  readonly next: number;
  /** Replacement text that `s///e` evaluates as code, read like the rest of the program. */
  readonly evaluated?: string;
}

// `s`, `tr` and `y` have two bodies. A bracket-delimited first body allows any delimiter next.
const readTwoBodies = (source: string, from: number, word: string): Quote | null => {
  const open = source[from] ?? '';
  const first = readBody(source, from + 1, open);

  if (first === null || interpolates(first.text, open)) {
    return null;
  }

  let secondFrom = first.next;
  let secondOpen = open;

  if (open in CLOSERS) {
    secondFrom = first.next;

    while (/\s/u.test(source[secondFrom] ?? '')) {
      secondFrom += 1;
    }

    secondOpen = source[secondFrom] ?? '';
    secondFrom += 1;
  }

  const second = readBody(source, secondFrom, secondOpen);

  if (second === null) {
    return null;
  }

  const { flags, next } = readFlags(source, second.next);

  if (word !== 's') {
    return { next };
  }

  const evaluations = flags.split('e').length - 1;

  // `ee` evaluates the result of the first evaluation, which cannot be read here.
  if (evaluations > 1 || (evaluations === 0 && interpolates(second.text, secondOpen))) {
    return null;
  }

  return evaluations === 1 ? { next, evaluated: second.text } : { next };
};

const readOneBody = (source: string, from: number, word: string): Quote | null => {
  const open = source[from] ?? '';
  const body = readBody(source, from + 1, open);

  if (body === null) {
    return null;
  }

  const interpolating = word !== 'q' && word !== 'qw';

  if (interpolating && interpolates(body.text, open)) {
    return null;
  }

  return { next: readFlags(source, body.next).next };
};

const delimiterAfter = (source: string, from: number): number => {
  let position = from;

  while (/\s/u.test(source[position] ?? '')) {
    position += 1;
  }

  const character = source[position] ?? '';
  const bareword = /^(?:=>|,|;|\)|\}|=[^~=])/u.test(source.slice(position, position + 2));
  const comment = position > from && character === '#';

  return character === '' || /[\w\s]/u.test(character) || bareword || comment ? -1 : position;
};

const endsTerm = (code: string): boolean => {
  const text = code.trimEnd();
  const last = text.at(-1) ?? '';

  if (/[)\]}"'$]/u.test(last)) {
    return true;
  }

  const word = /[A-Za-z_]\w*$/u.exec(text)?.[0];

  return /\w/u.test(last) && !(word !== undefined && MATCH_AFTER_WORD.has(word));
};

const identifierAt = (source: string, from: number): string =>
  /^[A-Za-z_]\w*/u.exec(source.slice(from))?.[0] ?? '';

// Handles a quote-like word at `from`. Returns the position after it, or null when unreadable.
const quoteLike = (source: string, from: number, word: string): Quote | null => {
  const delimiter = delimiterAfter(source, from + word.length);

  if (delimiter === -1) {
    return { next: from };
  }

  return word === 's' || word === 'tr' || word === 'y'
    ? readTwoBodies(source, delimiter, word)
    : readOneBody(source, delimiter, word);
};

const readQuoted = (source: string, from: number, quote: string): Body | null => {
  const body = readBody(source, from + 1, quote);

  return body === null || (quote === '"' && interpolates(body.text, quote)) ? null : body;
};

interface Step {
  readonly code: string;
  readonly next: number;
}

const stepQuoted = (source: string, position: number, quote: string): Step | null => {
  const body = readQuoted(source, position, quote);

  return body === null ? null : { code: '""', next: body.next };
};

const stepWord = (source: string, position: number, code: string): Step | null => {
  const word = identifierAt(source, position);
  const quoted = QUOTE_WORDS.has(word) && !code.trimEnd().endsWith('->');
  const read = quoted ? quoteLike(source, position, word) : { next: position };

  if (read === null) {
    return null;
  }

  if (read.next === position) {
    return { code: word, next: position + word.length };
  }

  // The code of an `s///e` replacement stays in the program text for the denylist.
  const evaluated = read.evaluated === undefined ? '' : perlCode(read.evaluated);

  return evaluated === null ? null : { code: `""${evaluated}`, next: read.next };
};

const stepMatch = (source: string, position: number): Step | null => {
  const body = readBody(source, position + 1, '/');

  return body === null || interpolates(body.text, '/')
    ? null
    : { code: '""', next: readFlags(source, body.next).next };
};

const stepComment = (source: string, position: number): Step => {
  const end = source.indexOf('\n', position);

  return { code: '', next: end === -1 ? source.length : end };
};

const SIGILS = '$@%&';

const stepVariable = (source: string, position: number): Step => {
  const name = identifierAt(source, position + 1);

  return { code: (source[position] ?? '') + name, next: position + 1 + name.length };
};

const stepAt = (source: string, position: number, code: string): Step | null => {
  const character = source[position] ?? '';

  if (character === '"' || character === "'") {
    return stepQuoted(source, position, character);
  }

  if (SIGILS.includes(character)) {
    return stepVariable(source, position);
  }

  if (/[A-Za-z_]/u.test(character)) {
    return stepWord(source, position, code);
  }

  if (character === '/' && !endsTerm(code)) {
    return stepMatch(source, position);
  }

  if (character === '#' && !/[$@]$/u.test(code)) {
    return stepComment(source, position);
  }

  return { code: character, next: position + 1 };
};

/**
 * The program with string and regex bodies reduced to nothing, or null when a body can run
 * code. The result is checked for dangerous words and calls.
 */
const perlCode = (source: string): string | null => {
  let code = '';
  let position = 0;

  while (position < source.length) {
    const step = stepAt(source, position, code);

    if (step === null) {
      return null;
    }

    code += step.code;
    position = step.next;
  }

  return code;
};

export { perlCode };
