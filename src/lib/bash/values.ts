import { lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';

import type {
  Command,
  CommandArgument,
  Function as BashFunction,
  ParsedScript,
  Word,
  WordPart,
} from 'unbash';

import { joinStartup, UNKNOWN_STARTUP, type StartupState } from './startup';
import {
  emptyTaint,
  isTempStillTrusted,
  type TempKind,
  type TempTaint,
  type TrustedTempValue,
} from './temp-taint';
import { isSafeTemporaryTemplate, tmpdirDefaultIsSafe } from './tmpdir';
import type { ShellWord, SourceRange } from './types';

const SEGMENT_PLACEHOLDER = '\u0001';
const GLOB_CHARACTERS = /[*?[]/u;
const DYNAMIC_VALUE = '__tripwire_dynamic_shell_value__';
const TRUSTED_TEMP_ROOT = '/private/tmp/tripwire-provenance';
const BACKGROUND_PID_VALUE = '__tripwire_background_pid__';

interface Environment {
  dialect: 'bash' | 'zsh';
  cwd: string | null;
  cwdChoices?: readonly string[] | undefined;
  startup: StartupState;
  directoryStack: (string | null)[];
  /** Absolute literal `mkdir -p` targets made earlier on this path of the program. */
  readonly createdDirectories: Set<string>;
  readonly aliases: Map<string, string>;
  backgroundPidAvailable: boolean;
  readonly bindings: Map<string, ShellWord>;
  readonly functions: Map<string, BashFunction>;
  readonly temps: Map<string, TrustedTempValue>;
  /** Counters shared by every clone: commands that can replace or relink trusted temp paths. */
  readonly taint: TempTaint;
  /** Call-site words bound to `$@` inside a local function; null outside one or after `shift`/`set`. */
  positionalWords: readonly ShellWord[] | null;
}

interface StaticCommand {
  readonly command: Command;
  readonly head: string;
  readonly args: readonly string[];
}

const rangeOf = (node: { readonly pos: number; readonly end: number }): SourceRange => ({
  start: node.pos,
  end: node.end,
});

const basename = (value: string): string => {
  const index = value.lastIndexOf('/');

  return index === -1 ? value : value.slice(index + 1);
};

const emptyEnvironment = (): Environment => ({
  dialect: 'bash',
  cwd: null,
  startup: { kind: 'direct' },
  directoryStack: [],
  createdDirectories: new Set(),
  aliases: new Map(),
  backgroundPidAvailable: false,
  bindings: new Map(),
  functions: new Map(),
  temps: new Map(),
  taint: emptyTaint(),
  positionalWords: null,
});

const cloneEnvironment = (environment: Environment): Environment => ({
  dialect: environment.dialect,
  cwd: environment.cwd,
  cwdChoices: environment.cwdChoices,
  startup: joinStartup(environment.startup),
  directoryStack: [...environment.directoryStack],
  createdDirectories: new Set(environment.createdDirectories),
  aliases: new Map(environment.aliases),
  backgroundPidAvailable: environment.backgroundPidAvailable,
  bindings: new Map(environment.bindings),
  functions: new Map(environment.functions),
  temps: new Map(environment.temps),
  taint: environment.taint,
  positionalWords: environment.positionalWords,
});

const bindInheritedLiteral = (environment: Environment, name: string, value: string): void => {
  environment.bindings.set(name, {
    source: value,
    value,
    kind: 'literal',
    range: { start: 0, end: 0 },
    quoted: true,
    variable: name,
    inherited: true,
  });
};

const unverifiedEnvironment = (environment: Environment): Environment => {
  const child = cloneEnvironment(environment);
  child.startup = { kind: 'unverified', reason: UNKNOWN_STARTUP };

  return child;
};

const isQuotedPart = (part: WordPart): boolean =>
  part.type === 'SingleQuoted' ||
  part.type === 'DoubleQuoted' ||
  part.type === 'AnsiCQuoted' ||
  part.type === 'LocaleString';

const partsAreStatic = (parts: readonly WordPart[]): boolean =>
  parts.every((part) => {
    switch (part.type) {
      case 'Literal':
      case 'SingleQuoted':
      case 'AnsiCQuoted': {
        return true;
      }

      case 'DoubleQuoted':
      case 'LocaleString': {
        return partsAreStatic(part.parts);
      }

      case 'Glob': {
        return partsAreStatic(part.parts ?? []);
      }

      case 'SimpleExpansion':
      case 'ParameterExpansion':
      case 'CommandExpansion':
      case 'ArithmeticExpansion':
      case 'ProcessSubstitution':
      case 'ExtendedGlob':
      case 'BraceExpansion': {
        return false;
      }

      default: {
        return false;
      }
    }
  });

const wordIsStatic = (word: Word): boolean => partsAreStatic(word.parts ?? []);

const staticCommandOf = (script: ParsedScript | undefined): StaticCommand | null => {
  if (script === undefined || (script.errors?.length ?? 0) > 0 || script.commands.length !== 1) {
    return null;
  }

  const [statement] = script.commands;

  if (statement === undefined || statement.background === true) {
    return null;
  }

  const { command } = statement;

  if (command.type !== 'Command' || command.name === undefined || !wordIsStatic(command.name)) {
    return null;
  }

  if (
    command.prefix.some((item) => item.type === 'Assignment') ||
    command.args.some((word) => word.type !== 'Word' || !wordIsStatic(word))
  ) {
    return null;
  }

  return {
    command,
    head: basename(command.name.value),
    args: command.args.flatMap((word) => (word.type === 'Word' ? [word.value] : [])),
  };
};

const soleCommandExpansion = (word: Word): ParsedScript | undefined => {
  const parts = word.parts ?? [];

  if (parts.length !== 1) {
    return undefined;
  }

  const [part] = parts;

  if (part?.type === 'CommandExpansion') {
    return part.script;
  }

  if (part?.type !== 'DoubleQuoted' || part.parts.length !== 1) {
    return undefined;
  }

  const [child] = part.parts;

  return child?.type === 'CommandExpansion' ? child.script : undefined;
};

const commandIsShadowed = (command: StaticCommand, environment: Environment): boolean =>
  command.command.name?.value.includes('/') === false &&
  (environment.aliases.has(command.head) || environment.functions.has(command.head));

const generatedCwd = (parsed: StaticCommand, environment: Environment): string | null => {
  if (
    parsed.command.name?.value === 'pwd' &&
    parsed.args.length === 0 &&
    parsed.command.redirects.length === 0
  ) {
    return environment.cwd?.replace(/\n+$/u, '') ?? null;
  }

  return null;
};

// A sole command expansion whose command name is static and not shadowed by a function or alias.
const plainCommandExpansion = (
  script: ParsedScript | undefined,
  environment: Environment,
): Command | null => {
  const statement = script?.commands[0];
  const command = statement?.command;

  if (
    script === undefined ||
    (script.errors?.length ?? 0) > 0 ||
    script.commands.length !== 1 ||
    statement?.background === true ||
    command?.type !== 'Command' ||
    command.name === undefined ||
    !wordIsStatic(command.name) ||
    command.prefix.length > 0 ||
    command.redirects.length > 0 ||
    environment.functions.has(command.name.value) ||
    environment.aliases.has(command.name.value)
  ) {
    return null;
  }

  return command;
};

// The single path operand of `readlink -f PATH` or `realpath PATH`.
const canonicalPathOperand = (command: Command): Word | null => {
  let operands = command.args;

  if (command.name?.value === 'readlink' && operands[0]?.type === 'Word') {
    if (operands[0].value !== '-f') {
      return null;
    }

    operands = operands.slice(1);
  } else if (command.name?.value !== 'realpath') {
    return null;
  }

  const [operand] = operands;

  return operands.length === 1 && operand?.type === 'Word' ? operand : null;
};

const literalOperandValue = (operand: Word, environment: Environment): string | null => {
  const bound = boundWord(operand, environment);

  if (bound !== null) {
    return bound.kind === 'literal' ? bound.value : null;
  }

  return wordIsStatic(operand) && !operand.text.startsWith('~') ? operand.value : null;
};

// `$(readlink -f PATH)` and `$(realpath PATH)` over one literal operand: the canonical path as
// it exists now. A path that cannot be resolved stays unknown.
const resolvedLinkValue = (word: Word, environment: Environment): string | null => {
  const command = plainCommandExpansion(soleCommandExpansion(word), environment);
  const operand = command === null ? null : canonicalPathOperand(command);
  const value = operand === null ? null : literalOperandValue(operand, environment);

  if (
    value === null ||
    value === '' ||
    value.startsWith('-') ||
    (!path.isAbsolute(value) && environment.cwd === null)
  ) {
    return null;
  }

  try {
    return realpathSync(path.resolve(environment.cwd ?? '/', value));
  } catch {
    return null;
  }
};

const generatedPrintfValue = (args: readonly string[]): string | null => {
  const [format, value] = args;

  if (args.length === 1 && format !== undefined && !/%|\\(?![nrt\\])/u.test(format)) {
    return format
      .replaceAll(
        /\\(?<escape>[nrt\\])/gu,
        (_match, escape: string) => ({ n: '\n', r: '\r', t: '\t', '\\': '\\' })[escape] ?? '',
      )
      .replace(/\n+$/u, '');
  }

  return args.length === 2 && (format === '%s' || format === String.raw`%s\n`)
    ? (value?.replace(/\n+$/u, '') ?? '')
    : null;
};

const staticGeneratedValue = (word: Word, environment: Environment): string | null => {
  const link = resolvedLinkValue(word, environment);

  if (link !== null) {
    return link;
  }

  const parsed = staticCommandOf(soleCommandExpansion(word));

  if (parsed === null || commandIsShadowed(parsed, environment)) {
    return null;
  }

  const cwd = generatedCwd(parsed, environment);

  if (cwd !== null) {
    return cwd;
  }

  if (parsed.head === 'cat' && parsed.args.length === 0 && parsed.command.redirects.length === 1) {
    const [redirect] = parsed.command.redirects;

    if (redirect?.type !== 'HereDoc') {
      return null;
    }

    if (redirect.delimiter?.quoted === true || partsAreStatic(redirect.body.parts ?? [])) {
      return redirect.body.text.replace(/\n+$/u, '');
    }

    return null;
  }

  return parsed.head === 'printf' ? generatedPrintfValue(parsed.args) : null;
};

const mktempArguments = (
  args: readonly string[],
): {
  readonly directory: boolean;
  readonly explicitDirectory: string | null;
  readonly positionals: readonly string[];
  readonly systemTempTemplate: boolean;
} => {
  let systemTempTemplate = false;
  let directory = false;
  let explicitDirectory: string | null = null;
  const positionals: string[] = [];

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];

    if (arg === '-t') {
      systemTempTemplate = true;
      index += 1;
    } else if (arg === '-p' || arg === '--tmpdir') {
      explicitDirectory = args[index + 1] ?? '';
      index += 1;
    } else if (arg?.startsWith('--tmpdir=') === true) {
      explicitDirectory = arg.slice('--tmpdir='.length);
    } else if (arg !== undefined && !arg.startsWith('-')) {
      positionals.push(arg);
    } else if (
      arg === '--directory' ||
      (arg !== undefined && /^-[A-Za-z]*d[A-Za-z]*$/u.test(arg))
    ) {
      directory = true;
    }
  }

  return { directory, explicitDirectory, positionals, systemTempTemplate };
};

const trustedMktempKind = (word: Word, environment: Environment): TempKind | null => {
  const parsed = staticCommandOf(soleCommandExpansion(word));

  if (
    parsed?.head !== 'mktemp' ||
    commandIsShadowed(parsed, environment) ||
    ['TMPDIR', 'TMP', 'TEMP'].some(
      (name) =>
        (environment.bindings.has(name) && environment.bindings.get(name)?.inherited !== true) ||
        environment.temps.has(name),
    )
  ) {
    return null;
  }

  const { directory, explicitDirectory, positionals, systemTempTemplate } = mktempArguments(
    parsed.args,
  );

  if (explicitDirectory !== null && !isSafeTemporaryTemplate(explicitDirectory)) {
    return null;
  }

  const kind: TempKind = directory ? 'directory' : 'file';

  if (positionals.length === 0 || systemTempTemplate || explicitDirectory !== null) {
    return kind;
  }

  const [template] = positionals;

  return positionals.length === 1 && template !== undefined && isSafeTemporaryTemplate(template)
    ? kind
    : null;
};

const expansionVariable = (part: WordPart): string | null => {
  if (part.type === 'SimpleExpansion') {
    const match = /^\$(?<name>[A-Za-z_][A-Za-z0-9_]*|[0-9]+|!)$/u.exec(part.text);

    return match?.groups?.['name'] ?? null;
  }

  if (
    part.type === 'ParameterExpansion' &&
    part.prefix === undefined &&
    part.operation === undefined &&
    part.index === undefined &&
    /^(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|!)$/u.test(part.parameter)
  ) {
    return part.parameter;
  }

  return null;
};

type Fragment =
  | {
      readonly kind: 'literal';
      readonly value: string;
      /** An unquoted leading part that may start with a tilde prefix. */
      readonly tilde?: boolean;
    }
  | {
      readonly kind: 'variable';
      readonly quoted: boolean;
      readonly variable: string;
      readonly fallback?: { readonly colon: boolean; readonly value: string };
    }
  | { readonly kind: 'segment'; readonly quoted: boolean };

// `${name##*/}` and `$(basename name)` yield one path segment: the result never contains a slash
// except the single value `/`, which only adds a separator.
const isSegmentParameter = (part: Extract<WordPart, { readonly type: 'ParameterExpansion' }>) =>
  part.prefix === undefined &&
  part.index === undefined &&
  /^[A-Za-z_][A-Za-z0-9_]*$/u.test(part.parameter) &&
  part.operation?.type === 'Remove' &&
  part.operation.operator === '##' &&
  part.operation.operand.value === '*/';

const isVariableOperand = (operand: CommandArgument | undefined): boolean => {
  if (operand?.type !== 'Word' || operand.parts?.length !== 1) {
    return false;
  }

  const [only] = operand.parts;
  const inner = only?.type === 'DoubleQuoted' && only.parts.length === 1 ? only.parts[0] : only;

  return inner !== undefined && expansionVariable(inner) !== null;
};

const isBasenameExpansion = (
  part: Extract<WordPart, { readonly type: 'CommandExpansion' }>,
  environment: Environment,
): boolean => {
  const command = plainCommandExpansion(part.script, environment);
  const [operand, suffix] = command?.args ?? [];

  return (
    command?.name?.value === 'basename' &&
    command.args.length <= 2 &&
    isVariableOperand(operand) &&
    (suffix === undefined || (suffix.type === 'Word' && wordIsStatic(suffix)))
  );
};

const defaultOperation = (
  part: Extract<WordPart, { readonly type: 'ParameterExpansion' }>,
): { readonly colon: boolean; readonly value: string } | null => {
  const { operation } = part;

  if (
    part.prefix !== undefined ||
    part.index !== undefined ||
    operation?.type !== 'Default' ||
    (operation.operator !== ':-' && operation.operator !== '-') ||
    !/^[A-Za-z_][A-Za-z0-9_]*$/u.test(part.parameter) ||
    !wordIsStatic(operation.operand)
  ) {
    return null;
  }

  return { colon: operation.operator === ':-', value: operation.operand.value };
};

const expansionFragment = (
  part: Extract<WordPart, { readonly type: 'SimpleExpansion' | 'ParameterExpansion' }>,
  quoted: boolean,
): Fragment | null => {
  const variable = expansionVariable(part);

  if (variable !== null) {
    return { kind: 'variable', quoted, variable };
  }

  if (part.type !== 'ParameterExpansion') {
    return null;
  }

  const fallback = defaultOperation(part);

  if (fallback !== null) {
    return { kind: 'variable', quoted, variable: part.parameter, fallback };
  }

  return isSegmentParameter(part) ? { kind: 'segment', quoted } : null;
};

// One fragment for a part that is not a quoting wrapper, or null when the part is not analyzable.
const partFragment = (
  part: WordPart,
  quoted: boolean,
  environment: Environment,
): Fragment | null => {
  switch (part.type) {
    case 'Literal':
    case 'SingleQuoted':
    case 'AnsiCQuoted': {
      return { kind: 'literal', value: part.value };
    }

    case 'SimpleExpansion':
    case 'ParameterExpansion': {
      return expansionFragment(part, quoted);
    }

    case 'CommandExpansion': {
      return isBasenameExpansion(part, environment) ? { kind: 'segment', quoted } : null;
    }

    case 'Glob': {
      return partsAreStatic(part.parts ?? []) ? { kind: 'literal', value: part.value } : null;
    }

    case 'DoubleQuoted':
    case 'LocaleString':
    case 'ArithmeticExpansion':
    case 'BraceExpansion':
    case 'ExtendedGlob':
    case 'ProcessSubstitution': {
      return null;
    }

    default: {
      return null;
    }
  }
};

const wordFragments = (word: Word, environment: Environment): Fragment[] | null => {
  const fragments: Fragment[] = [];

  const collect = (parts: readonly WordPart[], quoted: boolean): boolean =>
    parts.every((part) => {
      if (part.type === 'DoubleQuoted' || part.type === 'LocaleString') {
        return collect(part.parts, true);
      }

      if (
        part.type === 'Literal' &&
        !quoted &&
        fragments.length === 0 &&
        part.value.startsWith('~')
      ) {
        fragments.push({ kind: 'literal', value: part.value, tilde: true });

        return true;
      }

      const fragment = partFragment(part, quoted, environment);

      if (fragment !== null) {
        fragments.push(fragment);
      }

      return fragment !== null;
    });

  return collect(word.parts ?? [], false) ? fragments : null;
};

const literalText = (items: readonly Fragment[]): string =>
  items.map((fragment) => (fragment.kind === 'literal' ? fragment.value : '')).join('');

interface ScalarExpansion {
  readonly prefix: string;
  readonly quoted: boolean;
  readonly suffix: string;
  readonly variable: string;
}

const scalarExpansion = (word: Word, environment: Environment): ScalarExpansion | null => {
  const fragments = wordFragments(word, environment);
  const variables = fragments?.filter((fragment) => fragment.kind === 'variable') ?? [];
  const [variable] = variables;

  if (
    fragments === null ||
    variables.length !== 1 ||
    variable?.kind !== 'variable' ||
    variable.fallback !== undefined ||
    fragments.some((fragment) => fragment.kind === 'segment')
  ) {
    return null;
  }

  const variableIndex = fragments.indexOf(variable);

  return {
    prefix: literalText(fragments.slice(0, variableIndex)),
    quoted: variable.quoted,
    suffix: literalText(fragments.slice(variableIndex + 1)),
    variable: variable.variable,
  };
};

const quotedExpansion = (
  word: Word,
): { readonly variable: string; readonly suffix: string } | null => {
  const parts = word.parts ?? [];

  if (parts.length !== 1 || parts[0]?.type !== 'DoubleQuoted') {
    return null;
  }

  const children = parts[0].parts;

  if (children.length < 1 || children.length > 2) {
    return null;
  }

  const [firstChild] = children;
  const variable = firstChild === undefined ? null : expansionVariable(firstChild);

  if (variable === null) {
    return null;
  }

  const [, suffixPart] = children;

  if (suffixPart !== undefined && suffixPart.type !== 'Literal') {
    return null;
  }

  return { variable, suffix: suffixPart?.value ?? '' };
};

const trustedTempWord = (word: Word, environment: Environment): ShellWord | null => {
  const expansion = quotedExpansion(word);
  const temp = expansion === null ? undefined : environment.temps.get(expansion.variable);

  if (expansion === null || temp === undefined) {
    return null;
  }

  const { suffix, variable } = expansion;

  if (
    (suffix !== '' && !suffix.startsWith('/')) ||
    suffix.split('/').includes('..') ||
    suffix.includes('\0') ||
    !isTempStillTrusted(temp, environment.taint, suffix !== '')
  ) {
    return null;
  }

  return {
    source: word.text,
    value: `${TRUSTED_TEMP_ROOT}/${variable}${suffix}`,
    kind: 'trusted-temp-path',
    range: rangeOf(word),
    quoted: true,
    variable,
  };
};

// Resolve `..` without touching the file system, except that popping a symlink or an
// unknown segment is refused because the real parent would differ from the lexical one.
const popsSafely = (kept: readonly string[]): boolean => {
  const current = `/${kept.join('/')}`;

  if (current.includes(SEGMENT_PLACEHOLDER)) {
    return false;
  }

  try {
    return !lstatSync(current).isSymbolicLink();
  } catch {
    // A missing directory cannot be a link.
    return true;
  }
};

const normalizeLexically = (value: string): string | null => {
  if (!path.isAbsolute(value)) {
    return null;
  }

  const kept: string[] = [];

  for (const segment of value.split('/')) {
    if (segment === '..' && kept.length > 0) {
      if (!popsSafely(kept)) {
        return null;
      }

      kept.pop();
    } else if (segment !== '' && segment !== '.' && segment !== '..') {
      kept.push(segment);
    }
  }

  const joined = `/${kept.join('/')}`;

  return value.endsWith('/') && joined !== '/' ? `${joined}/` : joined;
};

// A guessed segment must not be able to become `.` or `..`.
const segmentTemplateIsSafe = (template: string): boolean =>
  template
    .split('/')
    .every(
      (segment) =>
        !segment.includes(SEGMENT_PLACEHOLDER) ||
        /[^.]/u.test(segment.replaceAll(SEGMENT_PLACEHOLDER, '')),
    );

const hasDotDot = (value: string): boolean => value.split('/').includes('..');

const resolveDotDots = (text: string, fragments: readonly Fragment[]): string | null => {
  if (!hasDotDot(text)) {
    return text;
  }

  if (path.isAbsolute(text)) {
    return normalizeLexically(text);
  }

  return fragments.some((fragment) => fragment.kind === 'literal' && hasDotDot(fragment.value))
    ? null
    : text;
};

interface Piece {
  readonly text: string;
  readonly template: boolean;
  readonly binding?: ShellWord;
}

const variablePiece = (
  fragment: Extract<Fragment, { readonly kind: 'variable' }>,
  binding: ShellWord | undefined,
  alone: boolean,
): Piece | null => {
  if (binding?.kind === 'dynamic' && binding.segmentTemplate !== undefined) {
    return { text: binding.segmentTemplate, template: true };
  }

  if (
    binding === undefined ||
    binding.kind === 'dynamic' ||
    binding.kind === 'trusted-temp-path' ||
    (binding.kind === 'background-pid' && !alone)
  ) {
    return null;
  }

  const { fallback } = fragment;

  // The hook value stands in for the real shell value, but the default applies when the real
  // Shell has none. Both must be safe.
  if (
    fallback !== undefined &&
    binding.inherited === true &&
    !tmpdirDefaultIsSafe(fallback.value)
  ) {
    return null;
  }

  const empty = binding.kind === 'literal' && binding.value === '';
  const text = fallback?.colon === true && empty ? fallback.value : binding.value;

  return !fragment.quoted && (/\s/u.test(text) || GLOB_CHARACTERS.test(text))
    ? null
    : { text, template: false, binding };
};

// A leading `~` or `~/` is the home directory. `~user`, `~+`, and `~-` need the account database
// or the directory stack, so the word stays unresolved and callers fail closed.
const expandTilde = (text: string, environment: Environment): string | null => {
  const match = /^~(?<user>[^/]*)(?<rest>\/[\s\S]*)?$/u.exec(text);

  if (match === null) {
    return text;
  }

  const home = environment.bindings.get('HOME');

  return match.groups?.['user'] === '' && home?.kind === 'literal' && home.value.startsWith('/')
    ? home.value + (match.groups['rest'] ?? '')
    : null;
};

const boundWord = (word: Word, environment: Environment): ShellWord | null => {
  const fragments = wordFragments(word, environment);

  if (fragments?.some((fragment) => fragment.kind !== 'literal') !== true) {
    return null;
  }

  let text = '';
  let template = false;
  let quoted = true;
  let bound: ShellWord | undefined;
  let name: string | undefined;

  for (const fragment of fragments) {
    if (fragment.kind === 'literal') {
      const expanded =
        fragment.tilde === true ? expandTilde(fragment.value, environment) : fragment.value;

      if (expanded === null) {
        return null;
      }

      text += expanded;
    } else {
      quoted &&= fragment.quoted;

      const piece =
        fragment.kind === 'segment'
          ? { text: SEGMENT_PLACEHOLDER, template: true }
          : variablePiece(
              fragment,
              environment.bindings.get(fragment.variable),
              fragments.length === 1,
            );

      if (piece === null) {
        return null;
      }

      template ||= piece.template;
      text += piece.text;

      if (fragment.kind === 'variable') {
        name ??= fragment.variable;
        bound ??= piece.binding;
      }
    }
  }

  const value = resolveDotDots(text, fragments);

  if (value === null) {
    return null;
  }

  if (template) {
    return segmentTemplateIsSafe(value)
      ? {
          source: word.text,
          value: word.value,
          kind: 'dynamic',
          range: rangeOf(word),
          quoted,
          segmentTemplate: value,
        }
      : null;
  }

  if (bound === undefined) {
    return null;
  }

  const { inherited: _inherited, segmentTemplate: _template, ...binding } = bound;

  return {
    ...binding,
    source: word.text,
    value,
    range: rangeOf(word),
    quoted,
    ...(name !== undefined && { variable: name }),
  };
};

const SPLIT_OR_GLOB = /[\s*?[]/u;

// A word whose only unknown part is one variable. The variable holds one of several known
// values, or a loop fills it from computed words. The word stays dynamic: only a rule that judges
// every value (or every list source) may rely on the extra facts.
const computedWord = (word: Word, environment: Environment): ShellWord | null => {
  const expansion = scalarExpansion(word, environment);

  if (expansion === null || expansion.prefix.startsWith('~')) {
    return null;
  }

  const binding = environment.bindings.get(expansion.variable);

  if (
    binding?.kind !== 'dynamic' ||
    binding.segmentTemplate !== undefined ||
    (binding.candidates === undefined && binding.listSources === undefined)
  ) {
    return null;
  }

  const { prefix, quoted, suffix, variable } = expansion;

  // An unquoted value with a space or a glob character becomes several words or a pattern.
  const candidates =
    binding.candidates !== undefined &&
    (quoted || binding.candidates.every((value) => !SPLIT_OR_GLOB.test(value)))
      ? binding.candidates.map((value) => `${prefix}${value}${suffix}`)
      : undefined;

  return {
    source: word.text,
    value: word.value,
    kind: 'dynamic',
    range: rangeOf(word),
    quoted,
    variable,
    ...(candidates !== undefined && { candidates }),
    origin: {
      variable,
      prefix,
      suffix,
      quoted,
      ...(binding.listSources !== undefined && { listSources: binding.listSources }),
    },
  };
};

const MAX_TARGET_PLACEHOLDERS = 4;

// Text where each variable with an unknown value became a SEGMENT_PLACEHOLDER, or null when a
// part of the word cannot be read.
const templateText = (fragments: readonly Fragment[], environment: Environment): string | null => {
  let text = '';

  for (const fragment of fragments) {
    if (fragment.kind === 'literal') {
      const expanded =
        fragment.tilde === true ? expandTilde(fragment.value, environment) : fragment.value;

      if (expanded === null) {
        return null;
      }

      text += expanded;
    } else if (fragment.kind === 'segment' || fragment.fallback !== undefined) {
      return null;
    } else {
      const binding = environment.bindings.get(fragment.variable);

      if (binding?.kind === 'literal' && (fragment.quoted || !SPLIT_OR_GLOB.test(binding.value))) {
        text += binding.value;
      } else if (binding === undefined || binding.kind === 'dynamic') {
        text += SEGMENT_PLACEHOLDER;
      } else {
        return null;
      }
    }
  }

  return text;
};

// Every component with an unknown part must start with literal text, and the path must start at a
// known place. A component that opens with an unknown part can be `..` or a whole path.
const targetTemplateIsSafe = (text: string): boolean => {
  const components = text.split('/');

  return (
    text.split(SEGMENT_PLACEHOLDER).length - 1 <= MAX_TARGET_PLACEHOLDERS &&
    !components.includes('..') &&
    !text.startsWith('~') &&
    !text.startsWith(SEGMENT_PLACEHOLDER) &&
    components.every(
      (component) =>
        !component.includes(SEGMENT_PLACEHOLDER) ||
        (!component.startsWith(SEGMENT_PLACEHOLDER) &&
          component.split(SEGMENT_PLACEHOLDER).length === 2),
    )
  );
};

// A redirect target such as `fu-lead-$l.txt` or `"$S/st$i.log"`: a known directory (the working
// directory or a literal prefix) and file names that spell some unknown text next to literal
// text. A redirect with a multi-word expansion is an error in the shell, so splitting adds no
// risk here. Rules judge the template under every fill that could complete a protected name.
const redirectTargetWord = (word: Word, environment: Environment): ShellWord | null => {
  const fragments = wordFragments(word, environment);

  if (fragments === null || fragments.every((fragment) => fragment.kind === 'literal')) {
    return null;
  }

  const text = templateText(fragments, environment);

  if (text === null || !text.includes(SEGMENT_PLACEHOLDER) || !targetTemplateIsSafe(text)) {
    return null;
  }

  return {
    source: word.text,
    value: word.value,
    kind: 'dynamic',
    range: rangeOf(word),
    quoted: (word.parts ?? []).some((part) => isQuotedPart(part)),
    segmentTemplate: text,
  };
};

const backgroundPidWord = (word: Word, environment: Environment): ShellWord | null => {
  const expansion = scalarExpansion(word, environment);

  if (
    !environment.backgroundPidAvailable ||
    expansion?.variable !== '!' ||
    expansion.prefix !== '' ||
    expansion.suffix !== ''
  ) {
    return null;
  }

  return {
    source: word.text,
    value: BACKGROUND_PID_VALUE,
    kind: 'background-pid',
    range: rangeOf(word),
    quoted: expansion.quoted,
    variable: '!',
  };
};

const SPLITTABLE_COMMAND_STRING = /^[A-Za-z0-9_@%+=:,./-]+(?:\s+[A-Za-z0-9_@%+=:,./-]+)*$/u;

/**
 * An unquoted `$NAME` bound to a plain multi-word literal splits on whitespace
 * like the shell does. Any quote, glob, or expansion character leaves it dynamic.
 */
const SPLITTABLE_ARGUMENT_STRING = /^[A-Za-z0-9_@%+=:,./{}-]+(?:\s+[A-Za-z0-9_@%+=:,./{}-]+)*$/u;

const splitBoundCommandString = (
  word: Word,
  environment: Environment,
  splittable: RegExp = SPLITTABLE_COMMAND_STRING,
): ShellWord[] | null => {
  const expansion = scalarExpansion(word, environment);

  if (
    expansion === null ||
    expansion.quoted ||
    expansion.prefix !== '' ||
    expansion.suffix !== ''
  ) {
    return null;
  }

  const binding = environment.bindings.get(expansion.variable);

  if (binding?.kind !== 'literal' || !/\s/u.test(binding.value.trim())) {
    return null;
  }

  const value = binding.value.trim();

  if (!splittable.test(value) || value.split(/\s+/u).includes('..')) {
    return null;
  }

  return value
    .split(/\s+/u)
    .map((piece) => ({
      source: word.text,
      value: piece,
      kind: 'literal',
      range: rangeOf(word),
      quoted: false,
      variable: expansion.variable,
    }));
};

const POSITIONAL_EXPANSION = /^(?<quote>"?)\$(?:@|\{@\})\k<quote>$/u;

/**
 * `"$@"` (or unquoted `$@` when no value needs splitting) inside a local
 * function expands to the words of its current call site.
 */
const positionalExpansion = (word: Word, environment: Environment): readonly ShellWord[] | null => {
  const match = POSITIONAL_EXPANSION.exec(word.text);
  const { positionalWords } = environment;

  if (match === null || positionalWords === null) {
    return null;
  }

  if (
    match.groups?.['quote'] === '' &&
    positionalWords.some(
      (item) => item.kind !== 'literal' || !/^[A-Za-z0-9_@%+=:,./-]+$/u.test(item.value),
    )
  ) {
    return null;
  }

  return positionalWords;
};

export {
  DYNAMIC_VALUE,
  SEGMENT_PLACEHOLDER,
  BACKGROUND_PID_VALUE,
  backgroundPidWord,
  boundWord,
  cloneEnvironment,
  bindInheritedLiteral,
  unverifiedEnvironment,
  computedWord,
  emptyEnvironment,
  isQuotedPart,
  redirectTargetWord,
  trustedMktempKind,
  positionalExpansion,
  SPLITTABLE_ARGUMENT_STRING,
  splitBoundCommandString,
  staticGeneratedValue,
  trustedTempWord,
  wordIsStatic,
};

export type { Environment };
