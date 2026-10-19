import type { ShellInvocation, ShellWord } from '../types';
import { awkProgramRisky } from './awk-program';
import { sedScriptRisky, EXPANSION } from './sed-script';
import { type OpaqueVerdict, refuse } from './verdict';
import { wordTemplate } from './word-template';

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

const programSeen = (fromFile: boolean, texts: readonly string[]): boolean =>
  fromFile || texts.length > 0;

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
      // After the program text (or a -f script file) a computed word is a data-file operand.
      if (programSeen(fromFile, texts)) {
        break;
      }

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

  return program.texts.some((text) => awkProgramRisky(text))
    ? refuse(
        'opaque-inline-code',
        `\`${seg.head}\` program text can run commands (\`system()\`, \`| "cmd"\`, \`getline\`) or write files (\`print > file\`). Tripwire does not inspect it. Write a script file and review it, or use a redirect outside awk.`,
      )
    : null;
};

// ── sed ──────────────────────────────────────────────────────────────────
interface SedScripts {
  readonly texts: readonly string[];
  readonly computed: boolean;
}

const SED_LONG_SCRIPT = /^--(?:expression|file)(?:=|$)/u;
const SED_SHORT_SCRIPT = /^-[a-zA-Z]*[ef]/u;
const SED_VALUE_OPTION = /^(?:-l|--line-length)$/u;
const SED_DETACHED_SUFFIX = /^-[a-zA-Z]*i$/u;

const UNQUOTED_EXPANSION = '\uE001';
const NUMBER_ADDRESS = /^[\d\uE000\uE001,+~]*[pdq]$/u;

// The script text of one word: the literal value, or the word read as a template.
const scriptText = (word: ShellWord | undefined): string | null => {
  if (word === undefined) {
    return null;
  }

  if (word.kind === 'literal') {
    return word.value;
  }

  const text = wordTemplate(word.source, EXPANSION, UNQUOTED_EXPANSION);

  // An unquoted expansion can split into words, so it may stand only for a line number.
  return text !== null && text.includes(UNQUOTED_EXPANSION) && !NUMBER_ADDRESS.test(text)
    ? null
    : (text?.replaceAll(UNQUOTED_EXPANSION, EXPANSION) ?? null);
};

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

  return { text: scriptText(words[index + 1]), width: 1, file };
};

// BSD `sed -i '' script file` gives the in-place suffix as a separate empty word.
const hasDetachedSuffix = (words: readonly ShellWord[], index: number): boolean => {
  const next = words[index + 1];

  return (
    SED_DETACHED_SUFFIX.test(words[index]?.value ?? '') &&
    isLiteral(next) &&
    next.value === '' &&
    words[index + 2] !== undefined
  );
};

const isScriptOption = (value: string): boolean =>
  SED_LONG_SCRIPT.test(value) || (!value.startsWith('--') && SED_SHORT_SCRIPT.test(value));

interface SedState {
  readonly texts: string[];
  operand: string | null | undefined;
  computed: boolean;
  hasScript: boolean;
}

// Reads one option word and returns how many words after it belong to the option.
const readSedOption = (words: readonly ShellWord[], index: number, state: SedState): number => {
  const value = words[index]?.value ?? '';

  if (isScriptOption(value)) {
    const found = sedScriptOption(words, index);
    state.hasScript = true;
    state.computed ||= found.text === null;

    if (!found.file && found.text !== null) {
      state.texts.push(found.text);
    }

    return found.width;
  }

  if (SED_VALUE_OPTION.test(value)) {
    return 1;
  }

  return hasDetachedSuffix(words, index) ? 1 : 0;
};

// Every script word is read: each `-e` value, or the first operand when no `-e` or `-f` is given.
// A word that is not literal is read as a template. A word that cannot be read makes the command
// unreadable. File operands after the script are not scripts.
const readSed = (words: readonly ShellWord[]): SedScripts => {
  const state: SedState = { texts: [], operand: undefined, computed: false, hasScript: false };
  let literalOptions = true;

  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];
    const value = word?.value ?? '';
    const literal = isLiteral(word);

    if (literalOptions && literal && value === '--') {
      literalOptions = false;
    } else if (literalOptions && literal && value.startsWith('-') && value !== '-') {
      index += readSedOption(words, index, state);
    } else if (state.operand === undefined) {
      state.operand = scriptText(word);
    }
  }

  if (!state.hasScript) {
    state.computed = state.operand === null;
    state.texts.push(
      ...(state.operand === null || state.operand === undefined ? [] : [state.operand]),
    );
  }

  return { texts: state.texts, computed: state.computed };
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
        '`sed` script commands `e`, `w`, `W`, `r`, `R` and the `s///e` and `s///w` flags run programs or touch files. Tripwire does not inspect them. Use `--sandbox`, or write a script file and review it.',
      )
    : null;
};

const isSed = (head: string): boolean => head === 'sed' || head === 'gsed';

export { AWK_HEADS, awkVerdict, isSed, sedVerdict };
