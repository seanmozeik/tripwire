// Ruby inline code is judged on its code. String bodies and comments are removed first, so a word
// such as `open` or `File` inside a string never counts. A double-quoted string that interpolates
// `#{ }` runs code, so it is refused. A few pure or read-only `File` calls on a literal relative
// path are reduced to a plain call because the denylist would otherwise refuse the word `File`.

const PROTECTED_NAME =
  /(?:^|\/)(?:\.env|\.ssh|\.aws|\.netrc|\.dev\.vars|\.gnupg|\.npmrc|\.git\/config)|\.(?:pem|key|p12|pfx)$|credential|secret|id_(?:rsa|ed25519|ecdsa|dsa)/iu;

const readString = (
  source: string,
  from: number,
  quote: string,
): { body: string; next: number } | null => {
  let position = from + 1;

  while (position < source.length && source[position] !== quote) {
    position += source[position] === '\\' ? 2 : 1;
  }

  return position >= source.length
    ? null
    : { body: source.slice(from + 1, position), next: position + 1 };
};

const safeLiteralPath = (body: string): boolean =>
  body !== '' &&
  !body.startsWith('/') &&
  !body.startsWith('~') &&
  !body.split('/').includes('..') &&
  !body.includes('#{') &&
  !PROTECTED_NAME.test(body);

const PURE_FILE_CALL = /File\.(?:basename|dirname|extname|join)$/u;
const READ_FILE_CALL = /File\.(?:read|readlines|foreach|exist\?|file\?|directory\?)\($/u;

/** The program with string bodies and comments removed, or null when a string can run code. */
const rubyCode = (source: string): string | null => {
  let code = '';
  let position = 0;

  while (position < source.length) {
    const character = source[position] ?? '';

    if (character === '"' || character === "'") {
      const read = readString(source, position, character);

      if (
        read === null ||
        (character === '"' && read.body.replaceAll(/\\./gsu, '').includes('#{'))
      ) {
        return null;
      }

      const readsLiteral = READ_FILE_CALL.test(code) && safeLiteralPath(read.body);

      code = readsLiteral ? code.replace(READ_FILE_CALL, 'x(') : code;
      code += '""';
      position = read.next;
    } else if (character === '#' && code.at(-1) !== '$') {
      const end = source.indexOf('\n', position);
      position = end === -1 ? source.length : end;
    } else {
      code += character;
      position += 1;
    }

    code = code.replace(PURE_FILE_CALL, 'x');
  }

  return code;
};

export { rubyCode };
