// Scan-only copies of tool output. Betterleaks reads one text and reports what
// its rules match in it. Two shapes defeat that on a first read:
//
//  - It reports only the first `Authorization` header it finds, so a real
//    credential after a placeholder header goes unreported.
//  - A value written as `a%20b%3Dsecret` is not the value the service reads.
//
// Each helper builds an extra text that the scanner reads in a second run. The
// caller merges those findings with the first run and redacts the original.

const AUTHORIZATION = /authorization/giu;
const MAX_AUTHORIZATION_SEGMENTS = 500;
const MAX_SEGMENT_CHARS = 4096;

// The Betterleaks curl rule starts at `curl` and takes the first header after
// it, so each later header gets its own synthetic `curl -H '` line.
const curlPrefix = (text: string, start: number): string => {
  const quote = text[start - 1];

  return `curl -H ${quote === '"' ? '"' : "'"}`;
};

// Every `Authorization` occurrence after the first, cut to the end of its line
// and placed on its own line behind a curl prefix. Returns null when there is
// nothing to split.
const authorizationSegments = (text: string): string | null => {
  const starts: number[] = [];

  for (const match of text.matchAll(AUTHORIZATION)) {
    starts.push(match.index);

    if (starts.length > MAX_AUTHORIZATION_SEGMENTS) {
      break;
    }
  }

  if (starts.length < 2) {
    return null;
  }

  return starts
    .slice(1)
    .map((start) => {
      const newline = text.indexOf('\n', start);
      const end = newline === -1 ? text.length : newline;

      return curlPrefix(text, start) + text.slice(start, Math.min(end, start + MAX_SEGMENT_CHARS));
    })
    .join('\n');
};

const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/gu;
const ENCODED_SPACE = /%20/gu;

const decodeRuns = (text: string): string =>
  text.replaceAll(PERCENT_RUN, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });

// Scan-only copies with percent-encoding undone. The second copy drops each
// encoded space, because a value such as `a%20b%3Dsecret` decodes to
// `a b=secret`, which no rule reads as one value, and `ab=secret` is one.
const urlDecodedCopies = (text: string): readonly string[] => {
  if (!text.includes('%')) {
    return [];
  }

  const decoded = decodeRuns(text);

  if (decoded === text) {
    return [];
  }

  const copies = [decoded];

  if (text.includes('%20')) {
    copies.push(decodeRuns(text.replaceAll(ENCODED_SPACE, '')));
  }

  return copies;
};

const escapeRegExp = (value: string): string =>
  value.replaceAll(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);

// `%3d` and `%3D` are the same byte, so hex letters match in both cases.
const percentForm = (char: string): string =>
  Array.from(new TextEncoder().encode(char))
    .map((byte) =>
      `%${byte.toString(16).padStart(2, '0')}`.replaceAll(
        /[a-f]/gu,
        (letter) => `[${letter}${letter.toUpperCase()}]`,
      ),
    )
    .join('');

// Spaces that a decoded copy may have lost: written, encoded, or form-encoded.
const SPACES = String.raw`(?:%20|\+|[ \t])*`;

// A pattern that matches `secret` as written, and also with any character
// percent-encoded and spaces between characters. A decoded finding maps back to
// the encoded original through it.
const encodedAwarePattern = (secret: string): string =>
  Array.from(secret)
    .map((char) => {
      const alternatives = [escapeRegExp(char), percentForm(char)];

      if (char === ' ') {
        alternatives.push(String.raw`\+`);
      }

      return `(?:${alternatives.join('|')})`;
    })
    .join(SPACES);

export { authorizationSegments, encodedAwarePattern, escapeRegExp, urlDecodedCopies };
