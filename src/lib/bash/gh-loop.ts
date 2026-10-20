import type { ShellWord } from './types';

// `for id in $(gh run list --json databaseId --jq '.[].databaseId'); do gh api repos/o/r/actions/runs/$id; done`
// is routine. The endpoint has a literal path head and one variable that holds numeric IDs from a
// gh read command, so the word is one argument that cannot add a flag or change the method.
//
// The check reads the text of the loop list, not its output. It accepts one `gh <group> list`
// call with literal flags and a `--jq` filter that ends in an ID field, so the lines are
// numbers or opaque IDs. Any other list source keeps the endpoint computed.

const LIST_GROUPS: ReadonlySet<string> = new Set(['run', 'pr', 'issue', 'release', 'workflow']);

// Flags of `gh <group> list` that select rows and take one literal value.
const VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--json',
  '--jq',
  '-q',
  '--limit',
  '-L',
  '--workflow',
  '-w',
  '--status',
  '-s',
  '--branch',
  '-b',
  '--state',
  '--event',
  '-e',
  '--user',
  '-u',
  '--repo',
  '-R',
  '--commit',
  '-c',
  '--base',
  '--head',
  '-H',
  '--label',
  '-l',
  '--author',
  '-A',
  '--assignee',
  '-a',
]);

const SHELL_SPECIAL: ReadonlySet<string> = new Set('$`\\;&|<>(){}*?[]~!#'.split(''));

const ID_FILTER = /\.(?:databaseId|id|number)\s*$/u;

// Splits `text` on spaces, keeping quoted strings whole. Null when a quote stays open or the text
// holds a character that would run something else.
const tokenize = (text: string): readonly string[] | null => {
  const tokens: string[] = [];
  let current = '';
  let quote = '';
  let open = false;

  for (const char of text) {
    if (quote !== '') {
      if (char === quote) {
        quote = '';
      } else if (quote === '"' && ['$', '`', '\\'].includes(char)) {
        return null;
      } else {
        current += char;
      }
    } else if (char === '"' || char === "'") {
      quote = char;
      open = true;
    } else if (/[\s]/u.test(char)) {
      if (current !== '' || open) {
        tokens.push(current);
        current = '';
        open = false;
      }
    } else if (SHELL_SPECIAL.has(char)) {
      return null;
    } else {
      current += char;
    }
  }

  if (quote !== '') {
    return null;
  }

  if (current !== '' || open) {
    tokens.push(current);
  }

  return tokens;
};

const listsIds = (source: string): boolean => {
  if (!source.startsWith('$(') || !source.endsWith(')')) {
    return false;
  }

  const tokens = tokenize(source.slice(2, -1));
  const [head, group, sub, ...flags] = tokens ?? [];

  if (head !== 'gh' || group === undefined || !LIST_GROUPS.has(group) || sub !== 'list') {
    return false;
  }

  let filter: string | undefined;

  for (let index = 0; index < flags.length; index += 2) {
    const flag = flags[index] ?? '';
    const value = flags[index + 1];

    if (!VALUE_FLAGS.has(flag) || value === undefined) {
      return false;
    }

    if (flag === '--jq' || flag === '-q') {
      filter = value;
    }
  }

  return filter !== undefined && ID_FILTER.test(filter) && flags.includes('--json');
};

const ENDPOINT_HEAD = /^[A-Za-z][A-Za-z0-9_./-]*\/$/u;
const ENDPOINT_TAIL = /^(?:\/[A-Za-z0-9_.-]+)*$/u;

/** True when the word is `<literal path>/$id` or `<literal path>/$id/<literal path>`. */
const loopIdEndpoint = (word: ShellWord): boolean => {
  const { origin } = word;

  return (
    origin?.listSources !== undefined &&
    origin.listSources.length > 0 &&
    ENDPOINT_HEAD.test(origin.prefix) &&
    ENDPOINT_TAIL.test(origin.suffix) &&
    origin.listSources.every((source) => /^\d+$/u.test(source) || listsIds(source))
  );
};

export { loopIdEndpoint };
