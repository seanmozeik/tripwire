import { parse } from 'graphql/language/parser';

import type { ShellInvocation } from './types';

const readOnlyGraphql = (source: string): boolean => {
  if (source.length > 65_536) {
    return false;
  }

  try {
    const document = parse(source, { noLocation: true, maxTokens: 12_000 });
    let queries = 0;

    for (const definition of document.definitions) {
      if (definition.kind === 'OperationDefinition' && definition.operation === 'query') {
        queries += 1;
      } else if (definition.kind !== 'FragmentDefinition') {
        return false;
      }
    }

    return queries > 0;
  } catch {
    return false;
  }
};

const VALUE_FLAGS = new Set([
  '--method',
  '-X',
  '--field',
  '-F',
  '--raw-field',
  '-f',
  '--input',
  '--header',
  '-H',
  '--hostname',
  '--cache',
  '--jq',
  '-q',
  '--template',
  '-t',
  '--preview',
  '-p',
]);

const FLAGS = new Set([
  '--paginate',
  '--slurp',
  '--silent',
  '--verbose',
  '--include',
  '-i',
  '--help',
  '--allow-escape-sequences',
]);

const BODY_FLAGS = new Set(['--field', '-F', '--raw-field', '-f', '--input']);
const FIELD_FLAGS = new Set(['--field', '-F', '--raw-field', '-f']);

const outboundFile = (name: string, value: string): boolean =>
  name === '--input' ||
  (['-F', '--field'].includes(name) && value.slice(value.indexOf('=') + 1).startsWith('@'));

const graphqlMutates = (
  query: string | null,
  method: string | null,
  unresolved: boolean,
): boolean =>
  unresolved ||
  (method !== null && !['GET', 'POST'].includes(method)) ||
  query === null ||
  !readOnlyGraphql(query);

const readOption = (
  invocation: ShellInvocation,
  index: number,
): { name: string; value: string; nextIndex: number } | 'unknown' | 'unresolved' => {
  const token = invocation.words[index]?.value ?? '';
  const equals = token.indexOf('=');
  const attachedShort = !token.startsWith('--') && token.length > 2;
  let name = token;
  let start = equals + 1;

  if (attachedShort) {
    name = token.slice(0, 2);
    start = token[2] === '=' ? 3 : 2;
  } else if (equals !== -1) {
    name = token.slice(0, equals);
  }

  if (!VALUE_FLAGS.has(name)) {
    return 'unknown';
  }

  if (attachedShort || equals !== -1) {
    return { name, value: token.slice(start), nextIndex: index };
  }

  const next = invocation.words[index + 1];

  return next?.kind === 'literal'
    ? { name, value: next.value, nextIndex: index + 1 }
    : 'unresolved';
};

// `gh` only reads `query`, but `q=` is accepted too so a short key is judged by
// its text rather than blocked as an unknown shape.
const queryText = (name: string, value: string): string | null => {
  const key = FIELD_FLAGS.has(name) ? ['query=', 'q='].find((k) => value.startsWith(k)) : undefined;

  return key === undefined ? null : value.slice(key.length);
};

const verdict = (
  graphql: boolean,
  body: boolean,
  method: string | null,
  query: string | null,
  unresolved: boolean,
): boolean => {
  if (graphql && body) {
    return graphqlMutates(query, method, unresolved);
  }

  // Preserve ordinary unparameterized endpoint lookups. The explicit-GET
  // exception requires literal argument boundaries throughout the command.
  return method === null ? body : unresolved || !['GET', 'HEAD'].includes(method);
};

// GH changes its default to POST for fields/body input. An explicit method
// overrides that default; fields on GET are query parameters, not mutations.
const classifyGhApi = (invocation: ShellInvocation): 'safe' | 'mutates' | 'unknown-flag' => {
  if (invocation.head !== 'gh' || invocation.tokens[1] !== 'api') {
    return 'safe';
  }

  let method: string | null = null;
  let body = false;
  let graphql = false;
  let unresolved = false;
  let query: string | null = null;
  let unknownFlag = false;

  for (let index = 2; index < invocation.words.length; index += 1) {
    const word = invocation.words[index];

    if (word === undefined) {
      return 'mutates';
    }

    unresolved ||= word.kind !== 'literal';
    const token = word.value;

    if (!token.startsWith('-')) {
      graphql ||= token === 'graphql';
    } else if (!FLAGS.has(token)) {
      const option = readOption(invocation, index);

      if (option === 'unresolved') {
        return 'mutates';
      }

      if (option === 'unknown') {
        // Gh rejects unknown flags itself (for example `-o`, which does not
        // exist). Report that instead of claiming a mutation.
        unknownFlag = true;
      } else {
        // Typed fields can read @file or stdin. Explicit GET must not turn an
        // uninspected local file into an allowed outbound query parameter.
        if (outboundFile(option.name, option.value)) {
          return 'mutates';
        }

        if (['--method', '-X'].includes(option.name)) {
          method = option.value;
        }

        body ||= BODY_FLAGS.has(option.name);

        const text = queryText(option.name, option.value);

        if (text !== null && query !== null) {
          return 'mutates';
        }

        query = text ?? query;

        index = option.nextIndex;
      }
    }
  }

  if (verdict(graphql, body, method, query, unresolved)) {
    return 'mutates';
  }

  return unknownFlag ? 'unknown-flag' : 'safe';
};

const ghApiMutates = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'mutates';

const ghApiUnknownFlag = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'unknown-flag';

export { ghApiMutates, ghApiUnknownFlag };
