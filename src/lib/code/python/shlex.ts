import type { CallArguments } from '../arguments';
import { data, requireData } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue, valueString } from '../values';

const quote = (word: string): string => {
  if (word === '') {
    return "''";
  }

  if (/^[a-zA-Z0-9_@%+=:,./-]+$/u.test(word)) {
    return word;
  }

  return `'${word.replaceAll("'", "'\"'\"'")}'`;
};

// Shlex.split with POSIX quotes and comments disabled. There is no shell
// expansion, globbing, operator interpretation or environment substitution.
const split = (source: string): Value => {
  let delimiter = '';
  let word = '';
  let started = false;
  const items: Value[] = [];

  const finish = () => {
    if (started) {
      if (items.length >= 128) {
        failInspection('Expanded command exceeds the argument limit.');
      }

      items.push(textValue(word));
      started = false;
      word = '';
    }
  };

  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];

    if (char === undefined) {
      return failInspection('Incomplete shell word.');
    }

    if (delimiter === '' && /[ \t\n\r]/u.test(char)) {
      finish();
    } else if (delimiter === char) {
      delimiter = '';
    } else if (delimiter === '' && (char === "'" || char === '"')) {
      delimiter = char;
      started = true;
    } else if (char === '\\' && delimiter !== "'") {
      index += 1;
      const next = source[index];

      if (next === undefined) {
        return failInspection('Unterminated shell escape.');
      }

      if (delimiter === '"' && next !== '"' && next !== '\\') {
        word += '\\';
      }

      word += next;
      started = true;
    } else {
      word += char;
      started = true;
    }
  }

  if (delimiter !== '') {
    return failInspection('Unterminated shell quote.');
  }

  finish();

  return { kind: 'list', items };
};

const shlexCall = (fn: Value, input: CallArguments): Value | null => {
  if (
    fn.kind !== 'symbol' ||
    !fn.name.startsWith('shlex.') ||
    input.keywords.size !== 0 ||
    input.positional.length !== 1
  ) {
    return null;
  }

  const { name } = fn;
  const { positional: args } = input;
  requireData(args);
  const [value] = args;

  if (value?.kind === 'string' && name === 'shlex.split') {
    return split(value.value);
  }

  if (value?.kind === 'string' && name === 'shlex.quote') {
    return textValue(quote(value.value));
  }

  if (name === 'shlex.join' && value?.kind === 'list') {
    if (value.opaque === true || value.unordered === true || value.items.length > 128) {
      return data;
    }

    return textValue(value.items.map((word) => quote(valueString(word))).join(' '));
  }

  return null;
};

export { shlexCall };
