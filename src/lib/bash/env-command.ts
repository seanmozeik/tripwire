import type { ShellWord, SourceRange } from './types';

type EnvEffect =
  | { readonly kind: 'clear' }
  | { readonly kind: 'unset'; readonly name: string }
  | { readonly kind: 'chdir'; readonly word: ShellWord }
  | { readonly kind: 'assign'; readonly name: string; readonly word: ShellWord };

interface EnvCommand {
  /** Every word with `-S` strings replaced by the argv that `env` builds from them. */
  readonly words: readonly ShellWord[];
  /** Index in `words` of the first command word. */
  readonly start: number;
  readonly effects: readonly EnvEffect[];
  /** Index in the submitted words just after the first `-S` string, when one was present. */
  readonly splitEnd: number | null;
}

interface EnvFailure {
  readonly error: string;
  readonly range: SourceRange;
}

type EnvSplit = { readonly argv: readonly string[] } | { readonly error: string };

type ValueOption = 'u' | 'C' | 'S' | 'P';

const SPLIT_WHITESPACE = new Set([' ', '\t', '\n', '\v', '\f', '\r']);
const LITERAL_ESCAPES = new Set(['\\', '#', '$', '"', "'"]);

const CONTROL_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['f', '\f'],
  ['n', '\n'],
  ['r', '\r'],
  ['t', '\t'],
  ['v', '\v'],
]);

const LONG_OPTIONS = [
  'ignore-environment',
  'null',
  'unset',
  'chdir',
  'split-string',
  'debug',
  'block-signal',
  'default-signal',
  'ignore-signal',
  'list-signal-handling',
  'help',
  'version',
] as const;

const LONG_VALUE_OPTIONS: ReadonlyMap<string, ValueOption> = new Map([
  ['unset', 'u'],
  ['chdir', 'C'],
  ['split-string', 'S'],
]);

const SHORT_VALUE_OPTIONS: ReadonlyMap<string, ValueOption> = new Map([
  ['u', 'u'],
  ['C', 'C'],
  ['S', 'S'],
  ['P', 'P'],
]);

const SHORT_FLAG_OPTIONS = new Set(['i', 'v', '0']);
const MAX_SPLIT_EXPANSIONS = 16;

/** Reads the escape that follows a backslash. Returns text to append, or an error. */
const readEscape = (
  next: string,
  quote: string | null,
): { readonly text: string; readonly separator: boolean } | { readonly error: string } => {
  if (next === '_') {
    return quote === null ? { text: '', separator: true } : { text: ' ', separator: false };
  }

  const control = CONTROL_ESCAPES.get(next);

  if (control !== undefined) {
    return { text: control, separator: false };
  }

  return LITERAL_ESCAPES.has(next)
    ? { text: next, separator: false }
    : { error: `The env -S string uses the escape \\${next}, which Tripwire cannot model.` };
};

/**
 * Splits an `env -S` string the way coreutils and BSD env do for the forms Tripwire can model.
 * Variable expansion, `\c`, and unknown escapes stay unresolved so the caller denies them.
 */
class EnvStringSplitter {
  readonly #characters: readonly string[];
  readonly #argv: string[] = [];
  #current = '';
  #inToken = false;
  #quote: string | null = null;
  #index = 0;

  constructor(text: string) {
    this.#characters = Array.from(text);
  }

  split(): EnvSplit {
    while (this.#index < this.#characters.length) {
      const error = this.#step(this.#characters[this.#index] ?? '');

      if (error === 'comment') {
        break;
      }

      if (error !== null) {
        return { error };
      }
    }

    if (this.#quote !== null) {
      return { error: 'The env -S string has an unterminated quote.' };
    }

    this.#endToken();

    return { argv: this.#argv };
  }

  #endToken(): void {
    if (this.#inToken) {
      this.#argv.push(this.#current);
    }

    this.#current = '';
    this.#inToken = false;
  }

  #append(text: string): void {
    this.#current += text;
    this.#inToken = true;
  }

  /** Consumes one character. Returns an error text, 'comment' to stop, or null to go on. */
  #step(character: string): string | null {
    if (character === '\\') {
      return this.#backslash();
    }

    const quote = this.#quote;

    if (quote === null && SPLIT_WHITESPACE.has(character)) {
      this.#endToken();
    } else if (quote === null && character === '#' && !this.#inToken) {
      return 'comment';
    } else if (quote === null && (character === '"' || character === "'")) {
      this.#quote = character;
      this.#inToken = true;
    } else if (quote === character) {
      this.#quote = null;
    } else if (character === '$' && quote !== "'") {
      return 'The env -S string expands a variable, which is computed at runtime.';
    } else {
      this.#append(character);
    }

    this.#index += 1;

    return null;
  }

  #backslash(): string | null {
    const next = this.#characters[this.#index + 1];

    if (next === undefined) {
      return 'The env -S string ends in a backslash.';
    }

    if (this.#quote === "'") {
      const escaped = next === '\\' || next === "'";
      this.#append(escaped ? next : '\\');
      this.#index += escaped ? 2 : 1;

      return null;
    }

    const escape = readEscape(next, this.#quote);

    if ('error' in escape) {
      return escape.error;
    }

    if (escape.separator) {
      this.#endToken();
    } else {
      this.#append(escape.text);
    }

    this.#index += 2;

    return null;
  }
}

const splitEnvString = (text: string): EnvSplit => new EnvStringSplitter(text).split();

const resolveLongOption = (name: string): string | undefined => {
  const exact = LONG_OPTIONS.find((option) => option === name);

  if (exact !== undefined) {
    return exact;
  }

  const matches = LONG_OPTIONS.filter((option) => option.startsWith(name));

  return matches.length === 1 ? matches[0] : undefined;
};

const splitWord = (value: string, origin: ShellWord): ShellWord => ({
  source: value,
  value,
  kind: 'literal',
  range: origin.range,
  quoted: true,
});

const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/u;

// `env` treats every argument that contains `=` before the command as an
// assignment, whatever the text before the `=` looks like: `env 'A B=1' cmd`
// runs `cmd`. The name is empty when the word is computed or not a valid
// variable name, so the caller skips the binding but still skips the word.
const assignmentName = (word: ShellWord): string | undefined => {
  const text = word.kind === 'literal' ? word.value : word.source.replace(/^['"]/u, '');
  const equals = text.indexOf('=');

  if (equals === -1) {
    return undefined;
  }

  const name = text.slice(0, equals);

  return IDENTIFIER.test(name) ? name : '';
};

interface ParseState {
  words: ShellWord[];
  index: number;
  readonly effects: EnvEffect[];
  splitEnd: number | null;
  expansions: number;
}

const failure = (error: string, word: ShellWord | undefined, whole: SourceRange): EnvFailure => ({
  error,
  range: word?.range ?? whole,
});

/** Applies one option value. Returns a failure when the option cannot be resolved. */
const applyOptionValue = (
  state: ParseState,
  option: ValueOption,
  value: ShellWord | undefined,
  consumed: number,
  whole: SourceRange,
): EnvFailure | null => {
  if (value === undefined) {
    return failure('An env option has no value.', state.words[state.index], whole);
  }

  if (option === 'u') {
    state.effects.push(
      value.kind === 'literal' ? { kind: 'unset', name: value.value } : { kind: 'clear' },
    );
  } else if (option === 'C') {
    state.effects.push({ kind: 'chdir', word: value });
  } else if (option === 'S') {
    if (value.kind !== 'literal') {
      return failure('An env -S string is computed at runtime.', value, whole);
    }

    const split = splitEnvString(value.value);

    if ('error' in split) {
      return failure(split.error, value, whole);
    }

    state.expansions += 1;

    if (state.expansions > MAX_SPLIT_EXPANSIONS) {
      return failure('Nested env -S strings exceed the supported depth.', value, whole);
    }

    state.splitEnd ??= state.index + consumed;
    state.words.splice(state.index, consumed, ...split.argv.map((part) => splitWord(part, value)));

    return null;
  }

  state.index += consumed;

  return null;
};

const valueAfter = (
  state: ParseState,
  attached: string | undefined,
  word: ShellWord,
): { readonly value: ShellWord | undefined; readonly consumed: number } => {
  if (attached !== undefined && attached !== '') {
    return { value: { ...word, source: attached, value: attached }, consumed: 1 };
  }

  return { value: state.words[state.index + 1], consumed: 2 };
};

const parseLongOption = (
  state: ParseState,
  word: ShellWord,
  whole: SourceRange,
): EnvFailure | null => {
  const body = word.value.slice(2);
  const equals = body.indexOf('=');
  const name = resolveLongOption(equals === -1 ? body : body.slice(0, equals));

  if (name === undefined) {
    return failure(`Tripwire cannot resolve the env option ${word.value}.`, word, whole);
  }

  if (name === 'ignore-environment') {
    state.effects.push({ kind: 'clear' });
  }

  const option = LONG_VALUE_OPTIONS.get(name);

  if (option === undefined) {
    state.index += 1;

    return null;
  }

  const attached = equals === -1 ? undefined : body.slice(equals + 1);

  const { value, consumed } =
    attached === undefined
      ? { value: state.words[state.index + 1], consumed: 2 }
      : { value: { ...word, source: attached, value: attached }, consumed: 1 };

  return applyOptionValue(state, option, value, consumed, whole);
};

const parseShortBundle = (
  state: ParseState,
  word: ShellWord,
  whole: SourceRange,
): EnvFailure | null => {
  const flags = Array.from(word.value.slice(1));

  for (const [position, flag] of flags.entries()) {
    const option = SHORT_VALUE_OPTIONS.get(flag);

    if (option !== undefined) {
      const { value, consumed } = valueAfter(state, flags.slice(position + 1).join(''), word);

      return applyOptionValue(state, option, value, consumed, whole);
    }

    if (!SHORT_FLAG_OPTIONS.has(flag)) {
      return failure(`Tripwire cannot resolve the env option ${word.value}.`, word, whole);
    }

    if (flag === 'i') {
      state.effects.push({ kind: 'clear' });
    }
  }

  state.index += 1;

  return null;
};

const parseOptions = (state: ParseState, whole: SourceRange): EnvFailure | null => {
  for (;;) {
    const word = state.words[state.index];

    if (word === undefined) {
      return null;
    }

    if (word.value === '--' && word.kind === 'literal') {
      state.index += 1;

      return null;
    }

    if (word.value === '-' && word.kind === 'literal') {
      state.effects.push({ kind: 'clear' });
      state.index += 1;
    } else if (word.kind === 'literal' && word.value.startsWith('--')) {
      const result = parseLongOption(state, word, whole);

      if (result !== null) {
        return result;
      }
    } else if (word.kind === 'literal' && word.value.startsWith('-')) {
      const result = parseShortBundle(state, word, whole);

      if (result !== null) {
        return result;
      }
    } else {
      return null;
    }
  }
};

/**
 * Parses `env` options, expands `-S` strings in place, and collects the environment effects.
 * Returns a failure when an option or `-S` string cannot be resolved statically.
 */
const parseEnvCommand = (
  words: readonly ShellWord[],
  whole: SourceRange,
): EnvCommand | EnvFailure => {
  const state: ParseState = {
    words: [...words],
    index: 1,
    effects: [],
    splitEnd: null,
    expansions: 0,
  };

  const failed = parseOptions(state, whole);

  if (failed !== null) {
    return failed;
  }

  for (;;) {
    const word = state.words[state.index];
    const name = word === undefined ? undefined : assignmentName(word);

    if (word === undefined || name === undefined) {
      break;
    }

    if (name !== '') {
      state.effects.push({ kind: 'assign', name, word });
    }

    state.index += 1;
  }

  return {
    words: state.words,
    start: state.index,
    effects: state.effects,
    splitEnd: state.splitEnd,
  };
};

export { assignmentName, parseEnvCommand, splitEnvString };

export type { EnvCommand, EnvEffect, EnvFailure };
