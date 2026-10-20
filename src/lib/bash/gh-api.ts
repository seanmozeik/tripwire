import { parse } from 'graphql/language/parser';

import { loopIdEndpoint } from './gh-loop';
import type { ShellInvocation, ShellWord } from './types';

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

const JQ_FLAGS = new Set(['--jq', '-q', '--template', '-t']);

// Headers that make GitHub treat a POST as another method.
const METHOD_OVERRIDE_HEADER = /^\s*x-(?:http-)?method(?:-override)?\s*:/iu;

// A custom credential header replaces the token that gh would send.
const CREDENTIAL_HEADER = /^\s*(?:proxy-)?authorization\s*:/iu;

const DEFAULT_HOST = 'github.com';

const BODY_FLAGS = new Set(['--field', '-F', '--raw-field', '-f', '--input']);
const FIELD_FLAGS = new Set(['--field', '-F', '--raw-field', '-f']);

const outboundFile = (name: string, value: string): boolean =>
  name === '--input' ||
  (['-F', '--field'].includes(name) && value.slice(value.indexOf('=') + 1).startsWith('@'));

const pick = (next: string | null, current: string | null): string | null => next ?? current;

// A quoted endpoint such as "repos/o/r/commits/$sha" has a literal path head and an
// unknown tail. It is one word, so it cannot add a flag or change the method.
const LITERAL_PATH_HEAD = /^[A-Za-z][^\s$`]*\//u;

const isComputed = (word: ShellWord): boolean =>
  word.kind !== 'literal' &&
  !(word.quoted && LITERAL_PATH_HEAD.test(word.value)) &&
  !loopIdEndpoint(word);

const overridesMethod = (option: { name: string; value: string }): boolean =>
  ['-H', '--header'].includes(option.name) && METHOD_OVERRIDE_HEADER.test(option.value);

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

  // A computed jq filter or template only shapes local output.
  if (JQ_FLAGS.has(name) && next !== undefined) {
    return { name, value: next.kind === 'literal' ? next.value : '', nextIndex: index + 1 };
  }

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

type GhApiClass = 'safe' | 'mutates' | 'unknown-flag' | 'computed' | 'credential' | 'foreign-host';

type OptionRisk = 'credential' | 'foreign-host';

// Options that redirect the credential: a custom header replaces the token that
// gh sends, and another host receives the request.
const optionRisk = (option: { name: string; value: string }): OptionRisk | null => {
  if (['-H', '--header'].includes(option.name) && CREDENTIAL_HEADER.test(option.value)) {
    return 'credential';
  }

  return option.name === '--hostname' && option.value !== DEFAULT_HOST ? 'foreign-host' : null;
};

const settle = (computed: boolean, risk: OptionRisk | null, unknownFlag: boolean): GhApiClass => {
  if (computed) {
    return 'computed';
  }

  return risk ?? (unknownFlag ? 'unknown-flag' : 'safe');
};

// GH changes its default to POST for fields/body input. An explicit method
// overrides that default; fields on GET are query parameters, not mutations.
const classifyGhApi = (invocation: ShellInvocation): GhApiClass => {
  if (invocation.head !== 'gh' || invocation.tokens[1] !== 'api') {
    return 'safe';
  }

  let method: string | null = null;
  let body = false;
  let graphql = false;
  let computed = false;
  let query: string | null = null;
  let unknownFlag = false;
  let risk: OptionRisk | null = null;

  for (let index = 2; index < invocation.words.length; index += 1) {
    const word = invocation.words[index];

    if (word === undefined) {
      return 'mutates';
    }

    computed ||= isComputed(word);
    const token = word.value;

    if (!token.startsWith('-')) {
      graphql ||= token === 'graphql';
    } else if (!FLAGS.has(token)) {
      const option = readOption(invocation, index);

      if (option === 'unresolved') {
        return 'computed';
      }

      if (option === 'unknown') {
        // Gh rejects unknown flags itself (for example `-o`, which does not
        // exist). Report that instead of claiming a mutation.
        unknownFlag = true;
      } else {
        // Typed fields can read @file or stdin. Explicit GET must not turn an
        // uninspected local file into an allowed outbound query parameter.
        if (outboundFile(option.name, option.value) || overridesMethod(option)) {
          return 'mutates';
        }

        risk ??= optionRisk(option);

        if (['--method', '-X'].includes(option.name)) {
          method = option.value.toUpperCase();
        }

        body ||= BODY_FLAGS.has(option.name);

        const text = queryText(option.name, option.value);

        // A second query text is ambiguous; treat it as a mutation.
        if (text !== null && query !== null) {
          return 'mutates';
        }

        query = pick(text, query);

        index = option.nextIndex;
      }
    }
  }

  if (verdict(graphql, body, method, query, computed)) {
    return 'mutates';
  }

  return settle(computed, risk, unknownFlag);
};

const ghApiMutates = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'mutates';

const ghApiUnknownFlag = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'unknown-flag';

const ghApiComputed = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'computed';

const ghApiCredentialHeader = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'credential';

const ghApiForeignHost = (invocation: ShellInvocation): boolean =>
  classifyGhApi(invocation) === 'foreign-host';

export { ghApiComputed, ghApiCredentialHeader, ghApiForeignHost, ghApiMutates, ghApiUnknownFlag };
