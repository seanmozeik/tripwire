import { parse, type AssignmentPrefix, type Word, type WordPart } from 'unbash';

import type { ShellInvocation, ShellWord, SourceRange } from './types';
import { DYNAMIC_VALUE, type Environment } from './values';

type ZshVariableExpansion =
  | { readonly kind: 'split'; readonly variable: string }
  | {
      readonly kind: 'variable';
      readonly variable: string;
      readonly quoted: boolean;
      readonly array: boolean;
    };

type ZshExpansion =
  | ZshVariableExpansion
  | { readonly kind: 'lines' | 'tokens'; readonly operand: Word };

type WordFactory = (value: string, kind?: ShellWord['kind']) => ShellWord;

interface ZshHost {
  readonly normalizeWord: (word: Word) => ShellWord;
  readonly gap: (message: string, range: SourceRange) => void;
}

const MAX_ZSH_WORDS = 128;

const variableExpansion = (source: string): ZshVariableExpansion | null => {
  const split = /^\$\{=(?<name>[A-Za-z_][A-Za-z0-9_]*)\}$/u.exec(source);
  const splitName = split?.groups?.['name'];

  if (splitName !== undefined) {
    return { kind: 'split', variable: splitName };
  }

  const parameter =
    /^(?<quote>"?)\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)(?<bracedArray>\[@\])?\}|(?<bare>[A-Za-z_][A-Za-z0-9_]*)(?<bareArray>\[@\])?)\k<quote>$/u.exec(
      source,
    );

  const groups = parameter?.groups ?? {};
  const name = groups['braced'] ?? groups['bare'];

  return name === undefined
    ? null
    : {
        kind: 'variable',
        variable: name,
        quoted: groups['quote'] === '"',
        array: groups['bracedArray'] !== undefined || groups['bareArray'] !== undefined,
      };
};

const singleOperand = (source: string): Word | null => {
  const script = parse(`tripwire-zsh-value ${source}`);
  const command = script.commands[0]?.command;

  if (
    script.commands.length !== 1 ||
    (script.errors?.length ?? 0) > 0 ||
    command?.type !== 'Command'
  ) {
    return null;
  }

  const [operand] = command.args;

  return command.prefix.length === 0 &&
    command.redirects.length === 0 &&
    command.args.length === 1 &&
    operand?.type === 'Word'
    ? operand
    : null;
};

// Unbash retains zsh flags as an opaque operation. Parse its exact operand as
// a word so the analyzer still visits every nested command substitution.
const zshExpansion = (word: Word): ZshExpansion | null => {
  const variable = variableExpansion(word.text);

  if (variable !== null) {
    return variable;
  }

  const groups = /^\$\{\((?<flag>[fz])\)(?<operand>[\s\S]+)\}$/u.exec(word.text)?.groups;
  const text = groups?.['operand'];

  if (text === undefined) {
    return null;
  }

  const source = /^[A-Za-z_][A-Za-z0-9_]*$/u.test(text) ? `"$${text}"` : text;
  const operand = /^["'$]/u.test(source) ? singleOperand(source) : null;

  return operand === null ? null : { kind: groups?.['flag'] === 'f' ? 'lines' : 'tokens', operand };
};

const zshLauncherOptionsSupported = (invocation: ShellInvocation, source?: ShellWord): boolean => {
  const sourceIndex =
    source === undefined ? invocation.words.length : invocation.words.indexOf(source);

  for (const word of invocation.words.slice(1, sourceIndex)) {
    if (word.value === '--' || word.value === '-' || !word.value.startsWith('-')) {
      break;
    }

    if (
      word.kind !== 'literal' ||
      !/^(?:-[cfns]+|--no-rcs|--no-globalrcs|--noexec)$/u.test(word.value)
    ) {
      return false;
    }
  }

  return true;
};

const lexicalOperator = (source: string, index: number): string =>
  /^(?:&&|\|\||\|&|;;|;&|[;|&])/u.exec(source.slice(index))?.[0] ?? source.charAt(index);

// (z) splits lexical tokens without evaluation or quote removal. Expansion and
// grouping text need a separate lexer model and stay unsupported here.
const zshTokens = (source: string): readonly string[] | null => {
  if (source.length > 65_536 || /[$`{}()[\]<>\0\r]|\\\n/u.test(source)) {
    return null;
  }

  const result: string[] = [];
  let token = '';
  let quote: '"' | "'" | null = null;

  const flush = (): void => {
    if (token !== '') {
      result.push(token);
      token = '';
    }
  };

  for (let index = 0; index < source.length; index += 1) {
    const character = source.charAt(index);

    if (character === '\\' && quote !== "'") {
      const next = source.charAt(index + 1);

      if (next === '') {
        return null;
      }

      token += character + next;
      index += 1;
    } else if (quote !== null) {
      token += character;

      if (character === quote) {
        quote = null;
      }
    } else if (character === '"' || character === "'") {
      quote = character;
      token += character;
    } else if (/[ \t\n]/u.test(character)) {
      flush();
    } else if (/[;|&]/u.test(character)) {
      flush();

      const operator = lexicalOperator(source, index);
      result.push(operator);
      index += operator.length - 1;
    } else {
      token += character;
    }

    if (result.length > MAX_ZSH_WORDS) {
      return null;
    }
  }

  flush();

  return quote === null && result.length <= MAX_ZSH_WORDS ? result : null;
};

const arrayVariable = (
  expansion: Extract<ZshVariableExpansion, { kind: 'variable' }>,
  elements: readonly ShellWord[],
  environment: Environment,
  makeWord: WordFactory,
): ShellWord[] => {
  if (expansion.quoted && !expansion.array) {
    return elements.every((element) => element.kind === 'literal') &&
      !environment.bindings.has('IFS')
      ? [makeWord(elements.map((element) => element.value).join(' '))]
      : [makeWord(DYNAMIC_VALUE, 'dynamic')];
  }

  return elements.map((element) => ({
    ...makeWord(element.value, element.kind),
    ...(element.candidates !== undefined && { candidates: element.candidates }),
  }));
};

const variableWords = (
  expansion: ZshVariableExpansion,
  environment: Environment,
  makeWord: WordFactory,
  gap: (message: string) => void,
): ShellWord[] => {
  const binding = environment.bindings.get(expansion.variable);

  if (binding?.arrayElements !== undefined && expansion.kind === 'variable') {
    return arrayVariable(expansion, binding.arrayElements, environment, makeWord);
  }

  if (binding?.kind !== 'literal' && binding?.arrayElements === undefined) {
    return [makeWord(DYNAMIC_VALUE, 'dynamic')];
  }

  if (expansion.kind === 'variable') {
    return [makeWord(binding.value)];
  }

  const ifs = environment.bindings.get('IFS');

  if (ifs !== undefined && (ifs.kind !== 'literal' || ifs.value !== ' \t\n\0')) {
    gap('zsh splitting with a changed IFS is not modeled.');

    return [makeWord(DYNAMIC_VALUE, 'dynamic')];
  }

  if (binding.arrayElements?.some((element) => element.kind !== 'literal') === true) {
    return [makeWord(DYNAMIC_VALUE, 'dynamic')];
  }

  return (binding.arrayElements?.map((element) => element.value) ?? [binding.value]).flatMap(
    (value) =>
      value
        .split(/[ \t\n\0]+/u)
        .filter((item) => item !== '')
        .map((item) => makeWord(item)),
  );
};

const normalizeZshWords = (
  word: Word,
  environment: Environment,
  host: ZshHost,
): ShellWord[] | null => {
  if (environment.dialect !== 'zsh') {
    return null;
  }

  const expansion = zshExpansion(word);

  if (expansion === null) {
    return null;
  }

  const range = { start: word.pos, end: word.end };

  const makeWord: WordFactory = (value, kind = 'literal') => ({
    source: word.text,
    value,
    kind,
    range,
    quoted: true,
  });

  const gap = (message: string): void => {
    host.gap(message, range);
  };

  let result: ShellWord[];

  if (expansion.kind === 'variable' || expansion.kind === 'split') {
    result = variableWords(expansion, environment, makeWord, gap);
  } else {
    const operand = host.normalizeWord(expansion.operand);

    if (operand.kind !== 'literal') {
      return [makeWord(DYNAMIC_VALUE, 'dynamic')];
    }

    const values =
      expansion.kind === 'lines'
        ? operand.value.split('\n').filter((value) => value !== '')
        : zshTokens(operand.value);

    if (values === null) {
      gap('The zsh expansion exceeds the supported lexical syntax or word limit.');

      return [makeWord(DYNAMIC_VALUE, 'dynamic')];
    }

    result = values.map((value) => makeWord(value));
  }

  if (result.length > MAX_ZSH_WORDS || result.some((value) => value.value.includes('\0'))) {
    gap(
      'The zsh expansion exceeds the word limit or contains a NUL byte that cannot be preserved in argv.',
    );

    return [makeWord(DYNAMIC_VALUE, 'dynamic')];
  }

  return result;
};

const scalarZshWord = (word: Word, words: readonly ShellWord[]): ShellWord => {
  const [only] = words;

  return words.length === 1 && only !== undefined
    ? only
    : {
        source: word.text,
        value: DYNAMIC_VALUE,
        kind: 'dynamic',
        range: { start: word.pos, end: word.end },
        quoted: true,
      };
};

const requiresZsh = (part: Extract<WordPart, { type: 'ParameterExpansion' }>): boolean =>
  part.parameter === '' && part.operation?.type === 'Default' && part.operation.operator === '=';

const zshArrayBinding = (
  assignment: AssignmentPrefix,
  elements: readonly ShellWord[],
): ShellWord => ({
  source: assignment.text,
  value: DYNAMIC_VALUE,
  kind: 'dynamic',
  range: { start: assignment.pos, end: assignment.end },
  quoted: false,
  arrayElements: elements,
});

export {
  MAX_ZSH_WORDS,
  normalizeZshWords,
  requiresZsh,
  scalarZshWord,
  zshLauncherOptionsSupported,
  zshArrayBinding,
};
