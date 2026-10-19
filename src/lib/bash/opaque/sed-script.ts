// A sed script is judged by parsing its commands, not by searching its text. Only a command that
// runs a program or touches a file counts: `e`, `w`, `W`, `r`, `R`, and the `e` and `w` flags of
// `s`. Words inside a regex, a replacement, a label or the text of `a`, `i` and `c` are data.
//
// A script that holds shell expansions is read as a template: each expansion becomes one marker
// character. A marker is data inside a regex, a replacement or a text block. It may also stand for a
// line number in an address when a plain `p`, `d` or `q` follows. It is risky anywhere else.

const EXPANSION = '\uE000';

const isSpace = (character: string | undefined): boolean =>
  character === ' ' || character === '\t' || character === '\n' || character === '\r';

const skipSpaces = (text: string, from: number): number => {
  let position = from;

  while (isSpace(text[position])) {
    position += 1;
  }

  return position;
};

// Position after the closing delimiter, or -1 when the part never closes.
const readDelimited = (text: string, from: number, delimiter: string): number => {
  let position = from;

  while (position < text.length) {
    const character = text[position];

    if (character === '\\') {
      position += 2;
    } else if (character === delimiter) {
      return position + 1;
    } else {
      position += 1;
    }
  }

  return -1;
};

const skipDigits = (text: string, from: number): number => {
  let position = from;

  while (/[\d\uE000]/u.test(text[position] ?? '')) {
    position += 1;
  }

  return position;
};

const skipPlainDigits = (text: string, from: number): number => {
  let position = from;

  while (/\d/u.test(text[position] ?? '')) {
    position += 1;
  }

  return position;
};

const skipRegexAddress = (text: string, from: number): number => {
  const custom = text[from] === '\\';
  const delimiter = custom ? text[from + 1] : '/';

  if (delimiter === undefined || delimiter === '\\' || delimiter === '\n') {
    return -1;
  }

  const end = readDelimited(text, from + (custom ? 2 : 1), delimiter);

  if (end === -1) {
    return -1;
  }

  let position = end;

  while (text[position] === 'I' || text[position] === 'M') {
    position += 1;
  }

  return position;
};

// One address: a line number, `first~step`, `$`, or a regex. Returns `from` when there is none.
const skipAddress = (text: string, from: number): number => {
  const character = text[from] ?? '';

  if (/[\d\uE000]/u.test(character)) {
    const number = skipDigits(text, from);

    return text[number] === '~' ? skipDigits(text, number + 1) : number;
  }

  if (character === '$') {
    return from + 1;
  }

  return character === '/' || character === '\\' ? skipRegexAddress(text, from) : from;
};

// `addr`, `addr1,addr2`, `addr1,+N`, `addr1,~N`. Returns -1 on a malformed second address.
const skipAddresses = (text: string, from: number): number => {
  const first = skipAddress(text, from);

  if (first === -1 || first === from) {
    return first;
  }

  const comma = skipSpaces(text, first);

  if (text[comma] !== ',') {
    return first;
  }

  const start = skipSpaces(text, comma + 1);
  const relative = text[start] === '+' || text[start] === '~';
  const second = relative ? skipDigits(text, start + 1) : skipAddress(text, start);

  return second === start ? -1 : second;
};

const skipBang = (text: string, from: number): number => {
  let position = skipSpaces(text, from);

  while (text[position] === '!') {
    position = skipSpaces(text, position + 1);
  }

  return position;
};

// The `s` command: pattern, replacement and flags. `e` and `w` flags, or any flag that is not
// known, make the command risky. Returns -1 for those and for a command that never closes.
const skipSubstitution = (text: string, from: number): number => {
  const delimiter = text[from];

  if (delimiter === undefined || delimiter === '\\' || /[\s\uE000]/u.test(delimiter)) {
    return -1;
  }

  const pattern = readDelimited(text, from + 1, delimiter);
  const replacement = pattern === -1 ? -1 : readDelimited(text, pattern, delimiter);

  if (replacement === -1) {
    return -1;
  }

  const flags = /^[A-Za-z0-9\uE000]*/u.exec(text.slice(replacement))?.[0] ?? '';

  return /[^gpiImM\d]/u.test(flags) ? -1 : replacement + flags.length;
};

const skipTransliteration = (text: string, from: number): number => {
  const delimiter = text[from];

  if (delimiter === undefined || delimiter === '\\' || /[\s\uE000]/u.test(delimiter)) {
    return -1;
  }

  const source = readDelimited(text, from + 1, delimiter);

  return source === -1 ? -1 : readDelimited(text, source, delimiter);
};

// Text of `a`, `i` and `c` runs to the first newline that is not escaped.
const skipText = (text: string, from: number): number => {
  let position = from;

  while (position < text.length) {
    if (text[position] === '\\') {
      position += 2;
    } else if (text[position] === '\n') {
      return position + 1;
    } else {
      position += 1;
    }
  }

  return text.length;
};

const skipLabel = (text: string, from: number, stops: RegExp): number => {
  let position = skipSpaces(text, from);

  while (position < text.length && !stops.test(text[position] ?? '')) {
    position += 1;
  }

  return position;
};

const SIMPLE_COMMANDS = 'pPdDgGhHnNxz=F';
const NUMBER_ADDRESS_COMMANDS = 'pdq';

// Position after one command, or -1 when the command is risky or unknown.
const skipCommand = (text: string, from: number): number => {
  const command = text[from] ?? '';

  if (command === '') {
    return -1;
  }

  if (command === '{' || SIMPLE_COMMANDS.includes(command)) {
    return from + 1;
  }

  if (command === 's') {
    return skipSubstitution(text, from + 1);
  }

  if (command === 'y') {
    return skipTransliteration(text, from + 1);
  }

  if ('aic'.includes(command)) {
    return skipText(text, from + 1);
  }

  if (command === ':') {
    return skipLabel(text, from + 1, /[\s;]/u);
  }

  if ('btT'.includes(command)) {
    return skipLabel(text, from + 1, /[\s;}]/u);
  }

  // `l`, `L`, `q` and `Q` take an optional number. Every other letter, the exec commands
  // `e`, `w`, `W`, `r` and `R` included, is refused.
  return 'lLqQ'.includes(command) ? skipPlainDigits(text, skipSpaces(text, from + 1)) : -1;
};

const endsCommand = (text: string, from: number): boolean => {
  const next = text[skipSpaces(text, from)];

  return next === undefined || next === ';' || next === '}' || next === '#';
};

const skipSeparators = (text: string, from: number): number => {
  let position = from;

  while (isSpace(text[position]) || text[position] === ';') {
    position += 1;
  }

  return position;
};

/** True when the script runs a program, touches a file, or cannot be read as sed commands. */
const sedScriptRisky = (script: string): boolean => {
  let position = skipSeparators(script, 0);

  while (position < script.length) {
    const character = script[position] ?? '';

    if (character === '}') {
      position = skipSeparators(script, position + 1);
    } else if (character === '#') {
      const end = script.indexOf('\n', position);
      position = end === -1 ? script.length : end + 1;
    } else {
      const start = position;
      const afterAddress = skipAddresses(script, position);

      if (afterAddress === -1) {
        return true;
      }

      const command = skipBang(script, afterAddress);
      const hasPlaceholder = script.slice(start, afterAddress).includes(EXPANSION);
      const letter = script[command] ?? '';

      if (
        hasPlaceholder &&
        !(
          letter !== '' &&
          NUMBER_ADDRESS_COMMANDS.includes(letter) &&
          endsCommand(script, command + 1)
        )
      ) {
        return true;
      }

      const next = skipCommand(script, command);

      if (next === -1) {
        return true;
      }

      position = skipSeparators(script, next);
    }
  }

  return false;
};

export { EXPANSION, sedScriptRisky };
