import type { Redirection } from 'unbash';

import type { ShellRedirect, ShellWord } from './types';

type Heredoc = NonNullable<ShellRedirect['heredoc']>;

const captureHeredoc = (
  redirect: Extract<Redirection, { type: 'HereDoc' }>,
  bindings: ReadonlyMap<string, ShellWord>,
): Heredoc => {
  const quoted = redirect.delimiter?.quoted === true;
  const { text } = redirect.body;

  const content =
    redirect.operator === '<<-' ? text.replaceAll(/(?<start>^|\n)\t+/gu, '$<start>') : text;

  return {
    content,
    quoted,
    ...(!quoted && content.includes('$') && { bindings: new Map(bindings) }),
  };
};

// These names can change between assignment and expansion, or have shell-specific semantics.
const SPECIAL =
  /^(?:_|BASH.*|ZSH.*|EPOCH.*|FUNCNAME|PIPESTATUS|RANDOM|SRANDOM|SECONDS|LINENO|PWD|OLDPWD|SHLVL|UID|EUID|PPID|GROUPS|DIRSTACK|HISTCMD|status|pipestatus|path|args|argv|signals|options)$/u;

const safeScalar = /^[a-zA-Z0-9_./@%+ -]+$/u;

// The shell analyzer also knows approximate paths for ordinary path policy.
// Source substitution needs the exact original bytes.
const directScalar = (binding: ShellWord): boolean =>
  binding.kind === 'literal' &&
  binding.inherited !== true &&
  binding.arrayElements === undefined &&
  safeScalar.test(binding.value) &&
  (binding.source === binding.value ||
    binding.source === `"${binding.value}"` ||
    binding.source === `'${binding.value}'`);

const homePath = ({ source, value }: ShellWord, home: ShellWord | undefined): boolean =>
  source.startsWith('~/') &&
  home?.kind === 'literal' &&
  home.inherited === true &&
  home.value.startsWith('/') &&
  value === home.value + source.slice(1);

const pathScalar = (binding: ShellWord, bindings: ReadonlyMap<string, ShellWord>): boolean => {
  const { source, value } = binding;

  if (homePath(binding, bindings.get('HOME'))) {
    return true;
  }

  const raw = source.startsWith('"') && source.endsWith('"') ? source.slice(1, -1) : source;

  const match = /^\$(?:\{(?<braced>\w+)\}|(?<bare>\w+))(?<suffix>\/[a-zA-Z0-9_./@%+ -]*)?$/u.exec(
    raw,
  );

  const name = match?.groups?.['braced'] ?? match?.groups?.['bare'];

  if (name === undefined || name !== binding.variable || SPECIAL.test(name)) {
    return false;
  }

  const origin = bindings.get(name);

  return (
    origin !== undefined &&
    directScalar(origin) &&
    value === origin.value + (match?.groups?.['suffix'] ?? '')
  );
};

const scalar = (
  name: string,
  body: Heredoc,
  visible: ReadonlyMap<string, ShellWord>,
): string | null => {
  const binding = body.bindings?.get(name);

  if (
    binding?.kind !== 'literal' ||
    binding !== visible.get(name) ||
    binding.inherited === true ||
    binding.arrayElements !== undefined ||
    SPECIAL.test(name) ||
    !safeScalar.test(binding.value)
  ) {
    return null;
  }

  return directScalar(binding) || pathScalar(binding, visible) ? binding.value : null;
};

const parameter = (
  body: Heredoc,
  visible: ReadonlyMap<string, ShellWord>,
  at: number,
  selections?: ReadonlyMap<string, string>,
): { value: string; end: number } | null => {
  const match = /\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?<plain>[A-Za-z_][A-Za-z0-9_]*))/uy;
  match.lastIndex = at;
  const groups = match.exec(body.content)?.groups;

  if (groups === undefined) {
    // A regexp anchor such as /x$/ is a literal dollar, even in an unquoted heredoc.
    return /[\s"'/.),]/u.test(body.content[at + 1] ?? '\n') ? { value: '$', end: at + 1 } : null;
  }

  const name = groups['braced'] ?? groups['plain'] ?? '';

  if (groups['plain'] !== undefined && /[:[=^]/u.test(body.content[match.lastIndex] ?? '')) {
    return null;
  }

  const value = selections?.get(name) ?? scalar(name, body, visible);

  return value === null ? null : { value, end: match.lastIndex };
};

// The shell expands an unquoted heredoc even inside the embedded language's strings and
// comments. Decode only the scalar and backslash forms whose bytes we know. Never execute
// substitutions, rescan expanded values or guess across line continuations.
const heredocSource = (
  body: Heredoc,
  visible: ReadonlyMap<string, ShellWord>,
  selections?: ReadonlyMap<string, string>,
): string | null => {
  const { content } = body;

  if (body.quoted || !/[$`\\]/u.test(content)) {
    return content;
  }

  if (content.length > 65_536 || /\\[\r\n]/u.test(content)) {
    return null;
  }

  let output = '';
  let start = 0;
  const special = /[$`\\]/gu;

  for (let match = special.exec(content); match !== null; match = special.exec(content)) {
    const { index } = match;
    output += content.slice(start, index);
    const [char] = match;

    if (char === '`') {
      return null;
    }

    if (char === '$') {
      const resolved = parameter(body, visible, index, selections);

      if (resolved === null) {
        return null;
      }

      output += resolved.value;
      special.lastIndex = resolved.end;
    } else {
      const next = content[index + 1] ?? '';

      if (/[$`\\]/u.test(next)) {
        output += next;
        special.lastIndex += 1;
      } else {
        output += char;
      }
    }

    start = special.lastIndex;

    if (output.length > 65_536) {
      return null;
    }
  }

  return output + content.slice(start);
};

const eligibleValues = (
  name: string,
  binding: ShellWord | undefined,
  visible: ReadonlyMap<string, ShellWord>,
) =>
  binding?.kind === 'dynamic' &&
  binding === visible.get(name) &&
  binding.heredocCandidates === true &&
  !SPECIAL.test(name)
    ? binding.candidates
    : undefined;

// Keep repeated references to one key correlated. A conditional assignment
// that may not run never receives the heredocCandidates proof.
const heredocChoices = (
  body: Heredoc,
  visible: ReadonlyMap<string, ShellWord>,
  limit: number,
): readonly string[] | null => {
  if (body.quoted || body.bindings === undefined || body.content.length > 65_536) {
    return null;
  }

  const names = new Set<string>();
  let rows: Map<string, string>[] = [];

  for (const match of body.content.matchAll(/\$\{?(?<name>[a-zA-Z_][a-zA-Z0-9_]*)/gu)) {
    const name = match.groups?.['name'] ?? '';
    const candidates = eligibleValues(name, body.bindings.get(name), visible);

    if (!names.has(name) && candidates !== undefined) {
      names.add(name);

      if (rows.length === 0) {
        rows.push(new Map());
      }

      if (candidates.length === 0 || rows.length * candidates.length > limit) {
        return null;
      }

      rows = rows.flatMap((row) => candidates.map((value) => new Map([...row, [name, value]])));
    }
  }

  const contents: string[] = [];
  let size = 0;

  for (const row of rows) {
    const resolved = heredocSource(body, visible, row);

    if (resolved === null) {
      return null;
    }

    size += resolved.length;

    if (size > 131_072) {
      return null;
    }

    contents.push(resolved);
  }

  return contents.length > 0 ? contents : null;
};

export { captureHeredoc, directScalar, heredocChoices, heredocSource };
