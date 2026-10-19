import type { ShellWord } from './types';

// Pure-value classifiers for words the analyzer marks dynamic. A word is
// Accepted only when every part is a literal binding, so the classifiers never
// Admit command substitution, unresolved variables, or option-shaped values.

type Bindings = ReadonlyMap<string, ShellWord>;

const VARIABLE_REFERENCE =
  /\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?<bare>[A-Za-z_][A-Za-z0-9_]*))/gu;

const PLAIN_GLOB_PATH = /^[A-Za-z0-9_@%+=:,./*?[\]-]+$/u;
const PURE_INTEGER = /^\d+$/u;
const ARITHMETIC_TOKEN = /\$?[A-Za-z_][A-Za-z0-9_]*|\d+|[-+*/%() ]/gu;

const literalBinding = (bindings: Bindings, name: string): string | null => {
  const binding = bindings.get(name);

  return binding?.kind === 'literal' ? binding.value : null;
};

const substituteLiteralBindings = (source: string, bindings: Bindings): string | null => {
  let substituted = '';
  let cursor = 0;

  for (const match of source.matchAll(VARIABLE_REFERENCE)) {
    const name = match.groups?.['braced'] ?? match.groups?.['bare'] ?? '';
    const value = literalBinding(bindings, name);

    if (value === null) {
      return null;
    }

    substituted += source.slice(cursor, match.index) + value;
    cursor = match.index + match[0].length;
  }

  return substituted + source.slice(cursor);
};

/**
 * Resolve a glob word whose variables are all literal bindings, such as
 * `$S/*.sh` after `S=scripts`. Returns the expanded pattern, or null when the
 * word is not a plain glob under a literal base.
 */
const literalGlobPattern = (word: ShellWord, bindings: Bindings): string | null => {
  const substituted = substituteLiteralBindings(word.source.replaceAll('"', ''), bindings);

  if (
    substituted === null ||
    !PLAIN_GLOB_PATH.test(substituted) ||
    !/[*?[]/u.test(substituted) ||
    substituted.includes('**') ||
    substituted.startsWith('-') ||
    /^\/[^/]*[*?[]/u.test(substituted) ||
    substituted.split('/').includes('..')
  ) {
    return null;
  }

  return substituted;
};

/**
 * True when `$((expression))` only combines integer literals and variables
 * bound to integer literals with plain arithmetic operators.
 */
const isPureIntegerArithmetic = (expression: string, bindings: Bindings): boolean => {
  const tokens = expression.match(ARITHMETIC_TOKEN) ?? [];

  if (tokens.join('') !== expression || !/\d|[A-Za-z_]/u.test(expression)) {
    return false;
  }

  return tokens.every((token) => {
    if (!/^\$?[A-Za-z_]/u.test(token)) {
      return true;
    }

    const value = literalBinding(bindings, token.replace(/^\$/u, ''));

    return value !== null && PURE_INTEGER.test(value);
  });
};

/** The expression inside a word that is exactly `key=$((expression))`. */
const arithmeticOperand = (word: ShellWord, keys: ReadonlySet<string>): string | null => {
  const match = /^"?(?<key>[a-z]+)=\$\(\((?<expression>.*)\)\)"?$/u.exec(word.source);
  const key = match?.groups?.['key'];

  return key !== undefined && keys.has(key) ? (match?.groups?.['expression'] ?? null) : null;
};

export { arithmeticOperand, isPureIntegerArithmetic, literalGlobPattern };
