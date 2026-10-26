import type { SyntaxNode, Redirection } from 'unbash';

import { inspectBuildTool } from './build-tools';
import { ExecutionCarriers } from './carriers';
import { resolveDirectory } from './cwd';
import { parseEnvCommand, type EnvCommand } from './env-command';
import type { ExecutionContext, ExecutionHost } from './execution-types';
import { inspectLauncher } from './launchers/handlers';
import { parseParallel } from './parallel';
import { PipelineInputInspector } from './pipeline-inputs';
import {
  getoptCommandWord,
  joinShellWords,
  parsePrefixOptions,
  parseShellArguments,
} from './shell-options';
import { rangeOf } from './static-command';
import { inspectToolWrapper } from './tool-wrappers';
import type { ExecutionCarrierAlias, ShellInvocation, ShellWord } from './types';
import { cloneEnvironment, unverifiedEnvironment, DYNAMIC_VALUE, type Environment } from './values';
import {
  FD_EXEC_FLAGS,
  FD_PLACEHOLDERS,
  FIND_EXEC_FLAGS,
  FIND_PLACEHOLDERS,
  HEAD_RENAMING_HEADS,
  PREFIX_WRAPPERS,
  RTK_WRAPPER_SUBCOMMANDS,
  SHELL_WRAPPER_HEADS,
  SUDO_OPTIONS,
  DOAS_OPTIONS,
  namedFlagValueIndex,
  pickExecRoot,
  skipHeadRenamingPrefix,
  skipOptions,
  type PrefixWrapper,
} from './wrappers';
import { zshLauncherOptionsSupported } from './zsh';

const applyEnvEffects = (command: EnvCommand, environment: Environment): void => {
  for (const effect of command.effects) {
    if (effect.kind === 'clear') {
      environment.bindings.clear();
    } else if (effect.kind === 'unset') {
      environment.bindings.delete(effect.name);
    } else if (effect.kind === 'chdir') {
      environment.cwd = resolveDirectory(
        effect.word,
        environment.cwd,
        environment.createdDirectories,
      );
    } else {
      environment.bindings.set(effect.name, {
        ...effect.word,
        value:
          effect.word.kind === 'literal'
            ? effect.word.value.slice(effect.name.length + 1)
            : DYNAMIC_VALUE,
      });
    }
  }
};

const wrapperEnvironment = (invocation: ShellInvocation, environment: Environment): Environment => {
  const child = cloneEnvironment(environment);

  if (['sudo', 'su', 'doas'].includes(invocation.head)) {
    child.bindings.delete('HOME');
  }

  if (
    invocation.head === 'chroot' ||
    (invocation.head === 'sudo' &&
      invocation.tokens
        .slice(1, skipHeadRenamingPrefix(invocation))
        .some((token) => /^(?:-[DR]|--chdir(?:=|$)|--chroot(?:=|$))/u.test(token)))
  ) {
    return unverifiedEnvironment(child);
  }

  return child;
};

const SOURCE_HEADS: ReadonlySet<string> = new Set(['source', '.']);
const STDIN_SOURCES = /^\/dev\/(?:stdin|fd\/\d+)$/u;

const sourceOperand = (invocation: ShellInvocation): ShellWord | undefined => {
  const [, first, second] = invocation.words;

  return first?.value === '--' ? second : first;
};

const sourcesStdin = (invocation: ShellInvocation): boolean => {
  const operand = sourceOperand(invocation);

  return operand?.kind === 'literal' && STDIN_SOURCES.test(operand.value);
};

const REPLACE_STRING = /^(?<flag>-I|-i|-J|--replace)=?(?<value>.*)$/u;

const computedWord = (word: ShellWord): ShellWord => ({
  ...word,
  kind: 'dynamic',
  value: DYNAMIC_VALUE,
});

// The xargs command substitutes each input item for the replacement string wherever it appears.
const xargsReplacement = (options: readonly ShellWord[]): string | null => {
  const index = options.findIndex((word) => REPLACE_STRING.test(word.value));
  const word = options[index];
  const groups = word === undefined ? undefined : REPLACE_STRING.exec(word.value)?.groups;

  if (groups === undefined) {
    return null;
  }

  const { flag, value } = groups;

  if (value !== undefined && value !== '') {
    return value;
  }

  return flag === '-I' || flag === '-J' ? (options[index + 1]?.value ?? null) : '{}';
};

class ExecutionInspector {
  readonly #carriers: ExecutionCarriers;
  readonly #host: ExecutionHost;
  readonly #pipelineInputs: PipelineInputInspector;

  constructor(host: ExecutionHost, carrierAliases: readonly ExecutionCarrierAlias[]) {
    this.#host = host;
    this.#carriers = new ExecutionCarriers(host, carrierAliases);
    this.#pipelineInputs = new PipelineInputInspector(host, this.#carriers);
  }

  inspectShellInput(
    invocation: ShellInvocation,
    redirects: readonly Redirection[],
    environment: Environment,
    context: ExecutionContext,
  ): boolean {
    const sourceBuiltin = SOURCE_HEADS.has(invocation.head);

    if (sourceBuiltin ? !sourcesStdin(invocation) : !SHELL_WRAPPER_HEADS.has(invocation.head)) {
      return false;
    }

    if (!sourceBuiltin && parseShellArguments(invocation.words).kind === 'script') {
      return true;
    }

    if (invocation.head === 'zsh' && !zshLauncherOptionsSupported(invocation)) {
      this.#host.addDiagnostic(
        'parse-error',
        'These zsh launcher options can change expansion semantics and are not modeled.',
        invocation.range,
      );

      return true;
    }

    const child = cloneEnvironment(environment);

    if (!sourceBuiltin) {
      child.dialect = invocation.head === 'zsh' ? 'zsh' : 'bash';
    }

    let inspected = context.inspectedPipelineInput;

    for (const [index, redirect] of redirects.entries()) {
      if (redirect.type === 'HereDoc') {
        const word: ShellWord = {
          source: redirect.body.text,
          value: redirect.body.text,
          kind: 'literal',
          range: rangeOf(redirect),
          quoted: redirect.delimiter?.quoted === true,
        };

        this.#host.inspectShellSource(word, child, context);
        inspected = true;
      } else if (redirect.operator === '<<<') {
        this.#host.inspectShellSource(invocation.redirects[index]?.target, child, context);
        inspected = true;
      } else if (redirect.operator === '<') {
        inspected ||= invocation.redirects[index]?.target.kind === 'literal';
      }
    }

    return inspected;
  }

  inspectWrapper(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
    inlineShellSource = false,
  ): void {
    if (
      invocation.head === 'eval' ||
      inspectToolWrapper(invocation, environment, context, this.#host) ||
      this.#carriers.inspect(invocation, environment, context) ||
      this.#inspectShellWrapper(invocation, environment, context, inlineShellSource) ||
      this.#inspectCommandTextWrapper(invocation, environment, context, inlineShellSource)
    ) {
      return;
    }

    this.#inspectExecutableWrapper(invocation, environment, context);
  }

  inspectPipelineInputs(
    commands: readonly SyntaxNode[],
    environment: Environment,
    context: ExecutionContext,
  ): ReadonlySet<number> {
    return this.#pipelineInputs.inspect(commands, environment, context);
  }

  #inspectShellWrapper(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
    inlineShellSource: boolean,
  ): boolean {
    if (!SHELL_WRAPPER_HEADS.has(invocation.head)) {
      return false;
    }

    const parsed = parseShellArguments(invocation.words);

    if (parsed.kind === 'script') {
      return true;
    }

    if (parsed.kind === 'command') {
      if (invocation.head === 'zsh' && !zshLauncherOptionsSupported(invocation, parsed.source)) {
        this.#host.addDiagnostic(
          'parse-error',
          'These zsh launcher options can change expansion semantics and are not modeled.',
          invocation.range,
        );

        return true;
      }

      const child = cloneEnvironment(environment);
      child.dialect = invocation.head === 'zsh' ? 'zsh' : 'bash';
      this.#host.inspectShellSource(parsed.source, child, context);

      return true;
    }

    const hasInspectionOnlyFlag =
      inlineShellSource ||
      invocation.tokens.includes('-n') ||
      invocation.tokens.includes('--noexec') ||
      invocation.tokens.includes('--help') ||
      invocation.tokens.includes('--version');

    if (!hasInspectionOnlyFlag) {
      this.#host.addDiagnostic(
        'dynamic-shell-source',
        'A shell wrapper has no inline program source that Tripwire can inspect.',
        invocation.range,
      );
    }

    return true;
  }

  #inspectCommandTextWrapper(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
    inlineShellSource: boolean,
  ): boolean {
    switch (invocation.head) {
      case 'trap': {
        this.#inspectTrap(invocation, environment, context);

        return true;
      }

      case 'source':
      case '.': {
        this.#inspectSourceBuiltin(invocation, context, inlineShellSource);

        return true;
      }

      case 'watch': {
        this.#inspectWatch(invocation, environment, context);

        return true;
      }

      case 'xargs':
      case 'gxargs': {
        this.#inspectXargs(invocation, environment, context);

        return true;
      }

      default: {
        return false;
      }
    }
  }

  #inspectWatch(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const start = skipHeadRenamingPrefix(invocation);
    const commandWords = invocation.words.slice(start);

    if (invocation.tokens.some((token) => /^-[A-Za-z]*x|^--exec$/u.test(token))) {
      this.#host.emitSynthetic(commandWords, invocation, environment, context);

      return;
    }

    const [first] = commandWords;
    const last = commandWords.at(-1);
    const dynamic = commandWords.find((word) => word.kind === 'dynamic');

    if (dynamic !== undefined) {
      this.#host.addDiagnostic(
        'dynamic-shell-source',
        'watch receives command text that is computed at runtime.',
        dynamic.range,
      );

      return;
    }

    if (first !== undefined && last !== undefined) {
      const value = commandWords.map((word) => word.value).join(' ');
      this.#host.inspectShellSource(
        {
          source: value,
          value,
          kind: 'literal',
          range: { start: first.range.start, end: last.range.end },
          quoted: true,
        },
        environment,
        context,
      );
    }
  }

  #inspectExecutableWrapper(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    if (invocation.head === 'env') {
      this.#inspectEnv(invocation, environment, context);
    } else if (invocation.head === 'sudo' || invocation.head === 'doas') {
      this.#inspectPrivilege(invocation, environment, context);
    } else if (HEAD_RENAMING_HEADS.has(invocation.head)) {
      const start = skipHeadRenamingPrefix(invocation);
      this.#host.emitSynthetic(
        invocation.words.slice(start),
        invocation,
        wrapperEnvironment(invocation, environment),
        context,
      );
    } else if (invocation.head === 'fd' || invocation.head === 'fdfind') {
      this.#inspectExecFlag(invocation, FD_EXEC_FLAGS, FD_PLACEHOLDERS, environment, context);
    } else if (invocation.head === 'find' || invocation.head === 'gfind') {
      this.#inspectExecFlag(invocation, FIND_EXEC_FLAGS, FIND_PLACEHOLDERS, environment, context);
    } else if (invocation.head === 'rtk') {
      this.#inspectRtk(invocation, environment, context);
    } else if (invocation.head === 'parallel') {
      this.#inspectParallel(invocation, environment, context);
    } else if (this.#inspectLauncher(invocation, environment, context)) {
      // The launcher handler judged the inner command.
    } else if (!this.#inspectBuildTool(invocation, environment, context)) {
      const prefix = Object.hasOwn(PREFIX_WRAPPERS, invocation.head)
        ? PREFIX_WRAPPERS[invocation.head]
        : undefined;

      if (prefix !== undefined) {
        this.#inspectPrefixWrapper(
          invocation,
          prefix,
          wrapperEnvironment(invocation, environment),
          context,
        );
      }
    }
  }

  #inspectEnv(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const parsed = parseEnvCommand(invocation.words, invocation.range);

    if ('error' in parsed) {
      this.#host.addDiagnostic(
        'dynamic-shell-source',
        `${parsed.error} Use env with literal options and a literal command.`,
        parsed.range,
      );

      return;
    }

    const child = parsed.effects.some((effect) => effect.kind === 'chdir')
      ? unverifiedEnvironment(environment)
      : wrapperEnvironment(invocation, environment);

    applyEnvEffects(parsed, child);
    this.#host.emitSynthetic(parsed.words.slice(parsed.start), invocation, child, context);
  }

  #inspectPrivilege(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const options = invocation.head === 'sudo' ? SUDO_OPTIONS : DOAS_OPTIONS;
    const { start, shell } = parsePrefixOptions(invocation.words, options);
    const child = wrapperEnvironment(invocation, environment);
    const commandWords = invocation.words.slice(start);

    if (shell && commandWords.length > 0) {
      const dynamic = commandWords.find((word) => word.kind !== 'literal');

      if (dynamic === undefined) {
        this.#host.inspectShellSource(joinShellWords(commandWords), child, context);
      } else {
        this.#host.addDiagnostic(
          'dynamic-shell-source',
          `${invocation.head} runs a shell command that is computed at runtime.`,
          dynamic.range,
        );
      }

      return;
    }

    this.#host.emitSynthetic(commandWords, invocation, child, context);
  }

  #inspectSourceBuiltin(
    invocation: ShellInvocation,
    context: ExecutionContext,
    inlineShellSource: boolean,
  ): void {
    const operand = sourceOperand(invocation);

    if (operand !== undefined && operand.kind !== 'literal' && operand.source.startsWith('<(')) {
      this.#host.addDiagnostic(
        'dynamic-shell-source',
        `${invocation.head} runs the output of a process substitution that Tripwire cannot inspect. Write the program to a file first.`,
        operand.range,
      );
    } else if (sourcesStdin(invocation) && !inlineShellSource && !context.inspectedPipelineInput) {
      this.#host.addDiagnostic(
        'dynamic-shell-source',
        `${invocation.head} reads a program from stdin that Tripwire cannot inspect.`,
        invocation.range,
      );
    }
  }

  #inspectParallel(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const parsed = parseParallel(invocation.words);

    if (parsed.kind === 'unresolved') {
      this.#host.addDiagnostic('dynamic-shell-source', parsed.message, invocation.range);

      return;
    }

    for (const source of parsed.sources) {
      this.#host.inspectShellSource(source, environment, context);
    }
  }

  #inspectLauncher(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): boolean {
    const action = inspectLauncher(invocation);

    if (action === null) {
      return false;
    }

    const child = wrapperEnvironment(invocation, environment);

    if (action.kind === 'unresolved') {
      this.#host.addDiagnostic('dynamic-shell-source', action.message, invocation.range);
    } else if (action.kind === 'command') {
      this.#host.emitSynthetic(action.words, invocation, child, context);
    } else if (action.kind === 'shell') {
      this.#host.inspectShellSource(action.word, child, context);
    } else if (action.kind === 'sources') {
      for (const word of action.words) {
        this.#host.inspectShellSource(word, child, context);
      }
    }

    return true;
  }

  #inspectBuildTool(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): boolean {
    const action = inspectBuildTool(invocation.head, invocation.words);

    if (action === null) {
      return false;
    }

    if (action.kind === 'unresolved') {
      this.#host.addDiagnostic('dynamic-shell-source', action.message, invocation.range);
    } else {
      this.#host.emitSynthetic(action.words, invocation, environment, context);
    }

    return true;
  }

  #inspectTrap(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const [, firstArgument, secondArgument] = invocation.words;
    const action = firstArgument?.value === '--' ? secondArgument : firstArgument;

    if (
      action === undefined ||
      action.value === '' ||
      action.value === '-' ||
      action.value === '-p' ||
      action.value === '-l'
    ) {
      return;
    }

    this.#host.inspectShellSource(action, environment, context);
  }

  #inspectXargs(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    const start = skipHeadRenamingPrefix(invocation);
    const replacement = xargsReplacement(invocation.words.slice(1, start));

    const commandWords = invocation.words
      .slice(start)
      .map((word): ShellWord =>
        replacement !== null && word.value.includes(replacement) ? computedWord(word) : word,
      );

    const executable =
      commandWords[0] ??
      ({
        kind: 'literal',
        quoted: false,
        range: invocation.range,
        source: 'echo',
        value: 'echo',
      } satisfies ShellWord);

    const generatedArgument: ShellWord = {
      kind: 'dynamic',
      quoted: false,
      range: invocation.range,
      source: '<xargs-input>',
      value: DYNAMIC_VALUE,
    };

    this.#host.emitSynthetic(
      [executable, ...commandWords.slice(1), generatedArgument],
      invocation,
      environment,
      context,
    );
  }

  #inspectExecFlag(
    invocation: ShellInvocation,
    flags: ReadonlySet<string>,
    placeholders: ReadonlySet<string>,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    for (let index = 1; index < invocation.words.length; index += 1) {
      const current = invocation.words[index];

      if (current !== undefined && flags.has(current.value)) {
        const inner: ShellWord[] = [];
        const root = pickExecRoot(invocation.words, index, flags === FD_EXEC_FLAGS ? 'fd' : 'find');

        for (let cursor = index + 1; cursor < invocation.words.length; cursor += 1) {
          const word = invocation.words[cursor];

          if (word === undefined || word.value === ';' || word.value === '+') {
            break;
          }

          inner.push(placeholders.has(word.value) ? root : word);
        }

        this.#host.emitSynthetic(inner, invocation, environment, context);
      }
    }
  }

  #inspectRtk(
    invocation: ShellInvocation,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    let index = 1;

    while (invocation.words[index]?.value.startsWith('-') === true) {
      index += 1;
    }

    const subcommand = invocation.words[index]?.value;

    if (subcommand === undefined) {
      return;
    }

    if (RTK_WRAPPER_SUBCOMMANDS.has(subcommand)) {
      const commandIndex = namedFlagValueIndex(
        invocation.words,
        new Set(['-c', '--command']),
        index + 1,
      );

      if (commandIndex !== null) {
        this.#host.inspectShellSource(invocation.words[commandIndex], environment, context);

        return;
      }

      this.#host.emitSynthetic(invocation.words.slice(index + 1), invocation, environment, context);

      return;
    }

    this.#host.emitSynthetic(invocation.words.slice(index), invocation, environment, context);
  }

  #inspectPrefixWrapper(
    invocation: ShellInvocation,
    spec: PrefixWrapper,
    environment: Environment,
    context: ExecutionContext,
  ): void {
    if (spec.shellFlag) {
      const command = getoptCommandWord(invocation.words, { short: 'c', long: ['--command'] });

      if (command !== null) {
        this.#host.inspectShellSource(command, environment, context);

        return;
      }
    }

    const variants = [
      new Set<string>(),
      ...(spec.ambiguousValueFlags ?? []).map((flag) => new Set([flag])),
    ];

    const starts = new Set<number>();

    for (const extra of variants) {
      let index = skipOptions(invocation.words, 1, new Set([...spec.valueFlags, ...extra]));

      const exempt = (spec.skipPositionalsUnless ?? []).some((flag) =>
        invocation.words.slice(1, index).some((word) => word.value === flag),
      );

      index += exempt ? 0 : spec.skipPositionals;
      starts.add(index);
    }

    for (const index of starts) {
      this.#host.emitSynthetic(invocation.words.slice(index), invocation, environment, context);
    }
  }
}

export { ExecutionInspector };

export type { ExecutionContext } from './execution-types';
