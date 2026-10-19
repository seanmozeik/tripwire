import type { ShellInvocation, ShellWord } from '../types';
import { type OpaqueVerdict, refuse } from './verdict';

// `awk` programs can pipe to commands and write files; `sed` scripts can run
// programs (`e`) and write files (`w`). Script files (`-f`) are not inspected.

const isLiteral = (word: ShellWord | undefined): word is ShellWord => word?.kind === 'literal';

// ── awk ──────────────────────────────────────────────────────────────────
const AWK_HEADS: ReadonlySet<string> = new Set(['awk', 'gawk', 'nawk', 'mawk', 'goawk']);

const AWK_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '-F',
  '-v',
  '-f',
  '-e',
  '-l',
  '-E',
  '--field-separator',
  '--assign',
  '--file',
  '--source',
  '--include',
  '--load',
  '--exec',
]);

const STD_STREAMS = />>?\s*["']\/dev\/(?:stderr|stdout)["']/gu;
const STRING_LITERAL = /"(?:[^"\\]|\\.)*"/gu;

const AWK_RISK =
  /\bsystem\s*\(|\bgetline\b|\bprint[f]?\b[^};\n]*(?:\|(?!\|)|>)|\bfflush\b|\bclose\s*\(|@load|@include|\bENVIRON\b|\bPROCINFO\b|\|&/u;

const awkUnresolved = (head: string): OpaqueVerdict =>
  refuse(
    'opaque-inline-code',
    `\`${head}\` has a program or option computed at runtime that Tripwire cannot inspect. Write the program as a literal.`,
  );

interface AwkProgram {
  readonly texts: readonly string[];
  readonly computed: boolean;
  readonly extension: boolean;
}

const awkOptionKind = (value: string): 'file' | 'source' | 'other' | null => {
  const name = value.split('=')[0] ?? '';
  const short = value.length > 2 && !value.startsWith('--') ? value.slice(0, 2) : name;

  if (short === '-f' || short === '--file') {
    return 'file';
  }

  if (short === '-e' || short === '--source') {
    return 'source';
  }

  return AWK_VALUE_OPTIONS.has(short) ? 'other' : null;
};

const awkOptionValue = (
  words: readonly ShellWord[],
  index: number,
): { readonly word: ShellWord | undefined; readonly width: number } => {
  const text = words[index]?.value ?? '';
  const word = words[index];

  if (word !== undefined && text.startsWith('--') && text.includes('=')) {
    return { word: { ...word, value: text.slice(text.indexOf('=') + 1) }, width: 0 };
  }

  if (word !== undefined && !text.startsWith('--') && text.length > 2) {
    return { word: { ...word, value: text.slice(2) }, width: 0 };
  }

  return { word: words[index + 1], width: 1 };
};

const readAwk = (words: readonly ShellWord[]): AwkProgram => {
  const texts: string[] = [];
  let computed = false;
  let extension = false;
  let fromFile = false;

  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];
    const text = word?.value ?? '';
    const kind = awkOptionKind(text);

    if (!isLiteral(word)) {
      computed = true;
    } else if (text === '--') {
      const program = words[index + 1];

      if (program !== undefined && !fromFile && texts.length === 0) {
        texts.push(program.value);
      }

      break;
    } else if (text.startsWith('-i')) {
      extension = true;
    } else if (kind !== null) {
      const { word: value, width } = awkOptionValue(words, index);
      fromFile ||= kind === 'file';
      computed ||= kind === 'source' && !isLiteral(value);

      if (kind === 'source' && isLiteral(value)) {
        texts.push(value.value);
      }

      index += width;
    } else if (!text.startsWith('-')) {
      if (!fromFile && texts.length === 0) {
        texts.push(text);
      }

      break;
    }
  }

  return { texts, computed, extension };
};

const awkVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const program = readAwk(seg.words);

  if (program.extension) {
    return refuse(
      'opaque-inline-code',
      '`awk -i` loads an extension or rewrites files in place, and Tripwire does not inspect it. Write the output with a redirect, or use sed -n.',
    );
  }

  if (program.computed) {
    return awkUnresolved(seg.head);
  }

  const risky = program.texts.some((text) =>
    AWK_RISK.test(text.replaceAll(STD_STREAMS, '').replaceAll(STRING_LITERAL, '""')),
  );

  return risky
    ? refuse(
        'opaque-inline-code',
        `\`${seg.head}\` program text can run commands (\`system()\`, \`| "cmd"\`, \`getline\`) or write files (\`print > file\`). Tripwire does not inspect it. Write a script file and review it, or use a redirect outside awk.`,
      )
    : null;
};

// ── sed ──────────────────────────────────────────────────────────────────
interface Substitution {
  readonly next: number;
  readonly flags: string;
}

// Reads the two delimited parts of an `s` or `y` command and its flags.
const skipSubstitution = (script: string, from: number): Substitution | null => {
  const delimiter = script[from];

  if (delimiter === undefined || delimiter === '\\' || delimiter === '\n') {
    return null;
  }

  let position = from + 1;

  for (let part = 0; part < 2; part += 1) {
    while (position < script.length && script[position] !== delimiter) {
      position += script[position] === '\\' ? 2 : 1;
    }

    if (position >= script.length) {
      return null;
    }

    position += 1;
  }

  const start = position;

  while (position < script.length && !/[\s;}]/u.test(script[position] ?? '')) {
    position += 1;
  }

  return { next: position, flags: script.slice(start, position) };
};

const skipAddress = (script: string, from: number): number => {
  const open = script[from] === '\\' ? from + 1 : from;
  const delimiter = script[open] ?? '/';
  let position = open + 1;

  while (position < script.length && script[position] !== delimiter) {
    position += script[position] === '\\' ? 2 : 1;
  }

  return position + 1;
};

const TEXT_COMMANDS = 'aicrR:btTlLqQ';

// Finds the commands that run a program or write a file: `e`, `w`, `W`, and the
// `e` and `w` flags of `s`. GNU `--sandbox` rejects them, so it is allowed.
const sedScriptRisky = (script: string): boolean => {
  let position = 0;

  while (position < script.length) {
    const character = script[position] ?? '';

    if (/[\s;{}!,~+$\d]/u.test(character)) {
      position += 1;
    } else if (character === '/' || character === '\\') {
      position = skipAddress(script, position);
    } else if (character === 'e' || character === 'w' || character === 'W') {
      return true;
    } else if (character === 's' || character === 'y') {
      const result = skipSubstitution(script, position + 1);

      if (result === null || /[ewW]/u.test(result.flags)) {
        return true;
      }

      position = result.next;
    } else if (TEXT_COMMANDS.includes(character)) {
      const end = script.indexOf('\n', position);
      position = end === -1 ? script.length : end + 1;
    } else {
      position += 1;
    }
  }

  return false;
};

interface SedScripts {
  readonly texts: readonly string[];
  readonly computed: boolean;
}

const SED_LONG_SCRIPT = /^--(?:expression|file)(?:=|$)/u;
const SED_SHORT_SCRIPT = /^-[a-zA-Z]*[ef]/u;

const sedScriptOption = (
  words: readonly ShellWord[],
  index: number,
): { readonly text: string | null; readonly width: number; readonly file: boolean } => {
  const word = words[index];
  const value = word?.value ?? '';
  const long = value.startsWith('--');
  const file = long ? value.startsWith('--file') : /^-[a-zA-Z]*f/u.test(value);
  const cut = long ? value.indexOf('=') + 1 : value.search(/[ef]/u) + 1;
  const attached = long && cut === 0 ? '' : value.slice(cut);

  if (attached !== '') {
    return { text: attached, width: 0, file };
  }

  const next = words[index + 1];

  return { text: isLiteral(next) ? next.value : null, width: 1, file };
};

const readSed = (words: readonly ShellWord[]): SedScripts => {
  const texts: string[] = [];
  let computed = false;
  let hasScript = false;

  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];
    const value = word?.value ?? '';

    if (!isLiteral(word)) {
      computed = true;
    } else if (value === '--') {
      const operand = words[index + 1];

      if (!hasScript && operand !== undefined) {
        texts.push(operand.value);
      }

      break;
    } else if (
      SED_LONG_SCRIPT.test(value) ||
      (!value.startsWith('--') && SED_SHORT_SCRIPT.test(value))
    ) {
      const option = sedScriptOption(words, index);
      hasScript = true;
      computed ||= option.text === null;

      if (!option.file && option.text !== null) {
        texts.push(option.text);
      }

      index += option.width;
    } else if (!value.startsWith('-')) {
      if (!hasScript) {
        texts.push(value);
      }

      break;
    }
  }

  return { texts, computed };
};

const sedVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  if (seg.words.some((word) => word.value === '--sandbox')) {
    return null;
  }

  const scripts = readSed(seg.words);

  if (scripts.computed) {
    return refuse(
      'opaque-inline-code',
      'sed has a script or option computed at runtime that Tripwire cannot inspect. Write the script as a literal, or add `--sandbox`.',
    );
  }

  return scripts.texts.some((script) => sedScriptRisky(script))
    ? refuse(
        'opaque-inline-code',
        '`sed` script commands `e`, `w`, `W` and the `s///e` and `s///w` flags run programs or write files. Tripwire does not inspect them. Use `--sandbox`, or write a script file and review it.',
      )
    : null;
};

const isSed = (head: string): boolean => head === 'sed' || head === 'gsed';

export { AWK_HEADS, awkVerdict, isSed, sedVerdict };
