import { readFileSync } from 'node:fs';

// Lines present in `next` but not in `prev`, compared trimmed.
// Whitespace-only differences are ignored — we want semantic additions.
// Every line terminator splits, so a lone carriage return cannot join two
// lines into one entry.
const LINE_BREAK_RE = /\r\n|[\n\r\u2028\u2029]/u;

const addedLines = (prev: string, next: string): string[] => {
  const prevSet = new Set(
    prev
      .split(LINE_BREAK_RE)
      .map((l) => l.trim())
      .filter((l) => l.length > 0),
  );

  return next
    .split(LINE_BREAK_RE)
    .filter((l) => l.trim().length > 0)
    .filter((l) => !prevSet.has(l.trim()));
};

const readFileOrEmpty = (path: string): string => {
  try {
    return readFileSync(path, 'utf8');
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
      return '';
    }

    throw error;
  }
};

export { addedLines, readFileOrEmpty };
