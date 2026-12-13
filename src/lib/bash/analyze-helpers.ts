import { homedir } from 'node:os';

import type { AssignmentPrefix, Command, ParsedScript, SyntaxNode } from 'unbash';

import { hookTemporaryDirectory } from '../environment';
import { newTrustedTemp, type TempKind } from './temp-taint';
import { inheritedTemporaryDirectory } from './tmpdir';
import type {
  BashAnalysisOptions,
  ShellInvocation,
  ShellProgram,
  ShellWord,
  SourceRange,
} from './types';
import {
  SEGMENT_PLACEHOLDER,
  backgroundPidWord,
  emptyEnvironment,
  bindInheritedLiteral,
  boundWord,
  type Environment,
  staticGeneratedValue,
  wordIsStatic,
} from './values';

// Only a direct foreground command finishes before a subsequent redirect.
// Stop at pipelines, loops, traps, functions and all nested shell sources.
const sequentialCommands = (script: ParsedScript): ReadonlySet<Command> => {
  const commands = new Set<Command>();

  const visit = (node: SyntaxNode): void => {
    if (node.type === 'Command') {
      commands.add(node);
    } else if (node.type === 'AndOr' || (node.type === 'Pipeline' && node.commands.length === 1)) {
      for (const child of node.commands) {
        visit(child);
      }
    } else if (node.type === 'Redirected') {
      visit(node.command);
    }
  };

  for (const statement of script.commands) {
    if (statement.background !== true) {
      visit(statement.command);
    }
  }

  return commands;
};

interface AssignmentEffect {
  readonly binding: ShellWord;
  readonly name: string;
  readonly trustedTemp: TempKind | null;
}

const initialEnvironment = (options: BashAnalysisOptions): Environment => {
  const environment = emptyEnvironment();
  environment.cwd = options.cwd;

  bindInheritedLiteral(environment, 'HOME', options.home ?? homedir());

  if (environment.cwd !== null) {
    bindInheritedLiteral(environment, 'PWD', environment.cwd);
  }

  const tmpdir = inheritedTemporaryDirectory(options.tmpdir ?? hookTemporaryDirectory());

  if (tmpdir !== null) {
    environment.bindings.set('TMPDIR', tmpdir);
  }

  for (const [index, value] of (options.positionalArguments ?? []).entries()) {
    bindInheritedLiteral(environment, (index + 1).toString(), value);
  }

  return environment;
};

const rangeOf = (node: { readonly pos: number; readonly end: number }): SourceRange => ({
  start: node.pos,
  end: node.end,
});

const basename = (value: string): string => {
  const index = value.lastIndexOf('/');

  return index === -1 ? value : value.slice(index + 1);
};

// A loop variable over `dir/*.ext` holds one path segment under a literal directory.
const globSegmentTemplate = (word: ShellWord | undefined): string | null => {
  // A glob that cannot be scanned stays a dynamic word that still holds its pattern text.
  if (
    word === undefined ||
    !/^[\w@%+=:,./*?[\]-]*$/u.test(word.value) ||
    word.value.includes('\0') ||
    (word.kind !== 'literal' && word.kind !== 'dynamic') ||
    word.quoted ||
    word.value.includes('**') ||
    word.value.includes('{') ||
    word.value.split('/').includes('..')
  ) {
    return null;
  }

  const slash = word.value.lastIndexOf('/');
  const directory = word.value.slice(0, slash + 1);
  const segment = word.value.slice(slash + 1);
  const guessed = segment.replaceAll(/\[[^\]]*\]|[*?]+/gu, SEGMENT_PLACEHOLDER);

  return !/[*?[]/u.test(directory) && guessed !== segment ? `${directory}${guessed}` : null;
};

const forgetsEveryVariable = (invocation: ShellInvocation): boolean =>
  ['let', 'source', '.', 'trap', 'eval'].includes(invocation.head) ||
  (['declare', 'typeset', 'local', 'export', 'readonly'].includes(invocation.head) &&
    invocation.flags.some((flag) => /^-[A-Za-z]*n/u.test(flag)));

const applyAssignment = (effect: AssignmentEffect, environment: Environment): void => {
  environment.temps.delete(effect.name);
  environment.bindings.delete(effect.name);

  if (effect.trustedTemp === null) {
    environment.bindings.set(effect.name, effect.binding);
  } else {
    environment.temps.set(
      effect.name,
      newTrustedTemp(effect.name, effect.trustedTemp, environment.taint),
    );
  }
};

const isExactAssignmentBinding = (
  assignment: AssignmentPrefix,
  normalizedValue: ShellWord | undefined,
  environment: Environment,
): boolean => {
  if (
    assignment.append === true ||
    assignment.index !== undefined ||
    assignment.value.type !== 'Word'
  ) {
    return false;
  }

  if (normalizedValue?.kind === 'literal') {
    return (
      wordIsStatic(assignment.value) ||
      staticGeneratedValue(assignment.value, environment) !== null ||
      boundWord(assignment.value, environment) !== null
    );
  }

  return (
    normalizedValue?.kind === 'background-pid' &&
    backgroundPidWord(assignment.value, environment) !== null
  );
};

const forgetPositionalsAfterShift = (
  invocation: ShellInvocation,
  environment: Environment,
): void => {
  if (invocation.head !== 'shift' && invocation.head !== 'set') {
    return;
  }

  environment.positionalWords = null;

  for (const bindingName of environment.bindings.keys()) {
    if (/^[0-9]+$/u.test(bindingName)) {
      environment.bindings.delete(bindingName);
    }
  }
};

const hasAllowBypass = (source: string, heredocRanges: readonly SourceRange[]): boolean => {
  const masked = source.split('');

  for (const range of heredocRanges) {
    for (let index = range.start; index < range.end && index < masked.length; index += 1) {
      if (masked[index] !== '\n' && masked[index] !== '\r') {
        masked[index] = ' ';
      }
    }
  }

  return /(?<prefix>^|\s)#\s*tripwire-allow:[ \t]*\S[^\r\n]*/u.test(masked.join(''));
};

const parseFailureProgram = (source: string, cause: unknown): ShellProgram => ({
  source,
  invocations: [],
  redirects: [],
  diagnostics: [
    {
      kind: 'parse-error',
      message: cause instanceof Error ? cause.message : 'The Bash parser failed.',
      range: { start: 0, end: source.length },
    },
  ],
  hasBypass: false,
});

export {
  applyAssignment,
  basename,
  forgetPositionalsAfterShift,
  forgetsEveryVariable,
  globSegmentTemplate,
  hasAllowBypass,
  initialEnvironment,
  isExactAssignmentBinding,
  parseFailureProgram,
  rangeOf,
  sequentialCommands,
};

export type { AssignmentEffect };
