#!/usr/bin/env bun
// Hook dispatcher: decode stdin, apply timed rules, and write the host response.
// Rule defects and timeouts allow the tool call and write an error log.
// Denials tell the agent which safe alternative to use.

import * as BunRuntime from '@effect/platform-bun/BunRuntime';
import { Cause, Data, Effect, Exit, Option, Schema } from 'effect';

import { analyzeBash, type BashAnalysisOptions } from './lib/bash';
import { NestedCommands } from './lib/code/interpreter/budget';
import type { InspectionContext } from './lib/code/interpreter/host-store';
import { commandDirectory } from './lib/command-directory';
import {
  CONFIG_PATH,
  loadConfigResult,
  mergeWithDefaults,
  type Config,
  type LogConfig,
  type ResolvedConfig,
} from './lib/config';
import { cursorHost, normalizeHookInput, type HookHost } from './lib/cursor';
import { type Decision, allow, deny, merge } from './lib/decision';
import { recordDecision } from './lib/decision-log';
import {
  type BashInput,
  type HookEvent,
  type ResolvedHookEvent,
  resolveHookEvent,
  HookEventSchema,
  type ReadInput,
  isBashInput,
  isReadInput,
  decodeCodeInput,
  decodeExecInput,
} from './lib/event.ts';
import { fileWriteTargets } from './lib/file-write-targets';
import { THROTTLED_HINT_RULES, shouldEmitHint } from './lib/hint-throttle';
import { logError } from './lib/log';
import { setReadAllowPaths } from './lib/read-allow-paths';
import { applyShellBypass } from './rules/bash-bypass';
import { bashDeny } from './rules/bash-deny';
import { bashGit } from './rules/bash-git';
import { bashNetworkInstall } from './rules/bash-network-install';
import { bashRedirect } from './rules/bash-redirect';
import { bashScopedRm } from './rules/bash-scoped-rm';
import { bashTarExplosion } from './rules/bash-tar-explosion';
import { configCustom } from './rules/config-custom';
import { codeDeny, embeddedCode, inspectCode, type CodePolicy } from './rules/embedded-code';
import { lazyCode } from './rules/lazy-code';
import { pathProtect } from './rules/path-protect';
import { readProtect } from './rules/read-protect';
import { bashReadProtect } from './rules/shell-read';
import { toolPolicy } from './rules/tool-policy';

const readStdin = async (): Promise<string> => {
  const chunks: Buffer[] = [];

  for await (const chunk of process.stdin) {
    const value: unknown = chunk;

    if (value instanceof Uint8Array) {
      chunks.push(Buffer.from(value));
    } else {
      throw new TypeError('Tripwire received a non-byte stdin chunk');
    }
  }

  return Buffer.concat(chunks).toString('utf8');
};

const NATIVE_HOST: HookHost = { kind: 'native' };
const RULE_TIMEOUT_MS = 400;
const PRIVATE_HOOK_FLAG = '--tripwire-hook';
const ANTIGRAVITY_HOOK_FLAG = '--antigravity';
const HookEventBatchSchema = Schema.Array(HookEventSchema).check(Schema.isMinLength(1));

const writeAllow = (host: HookHost = NATIVE_HOST): void => {
  if (host.kind === 'antigravity') {
    process.stdout.write(host.post ? '{}\n' : '{"decision":"allow"}\n');

    return;
  }

  if (host.kind === 'cursor' && !host.post) {
    process.stdout.write('{"continue":true,"permission":"allow"}\n');

    return;
  }

  process.stdout.write('{"continue": true}\n');
};

const cursorReason = (decision: Decision): string =>
  `[tripwire:${decision.rule}] ${decision.message}`;

const writeCursorPreGate = (decision: Decision): void => {
  const reason =
    decision.kind === 'ask'
      ? `${cursorReason(decision)} This unattended Cursor run cannot ask a human, so the action is denied.`
      : cursorReason(decision);

  process.stdout.write(
    `${JSON.stringify({
      continue: true,
      permission: 'deny',
      user_message: reason,
      agent_message: reason,
    })}\n`,
  );
};

// Codex rejects `hookSpecificOutput.additionalContext`. Its `turn_id`
// extension selects the narrower output without changing Claude responses.
const isCodex = (event: ResolvedHookEvent): boolean => event.turn_id !== undefined;

interface WarnOutput {
  hookEventName: string;
  additionalContext?: string;
}

const writeWarn = (event: ResolvedHookEvent, decision: Decision, host: HookHost): void => {
  if (host.kind === 'antigravity') {
    process.stdout.write(
      `${JSON.stringify({ decision: 'allow', reason: cursorReason(decision) })}\n`,
    );

    return;
  }

  if (host.kind === 'cursor') {
    process.stdout.write(
      `${JSON.stringify({
        continue: true,
        permission: 'allow',
        agent_message: cursorReason(decision),
      })}\n`,
    );

    return;
  }

  const eventName = event.hook_event_name;
  const reason = `[tripwire:${decision.rule}] ${decision.message}`;

  if (isCodex(event)) {
    // Codex rejects `additionalContext` on PreToolUse. Send only
    // `systemMessage`.
    process.stdout.write(`${JSON.stringify({ continue: true, systemMessage: reason })}\n`);

    return;
  }

  const hookSpecificOutput: WarnOutput = { hookEventName: eventName, additionalContext: reason };
  process.stdout.write(`${JSON.stringify({ continue: true, hookSpecificOutput })}\n`);
};

const writePreToolGate = (
  eventName: string,
  decision: Decision,
  host: HookHost = NATIVE_HOST,
): void => {
  if (host.kind === 'antigravity') {
    process.stdout.write(
      `${JSON.stringify({
        decision: decision.kind === 'deny' ? 'deny' : 'ask',
        reason: cursorReason(decision),
      })}\n`,
    );

    return;
  }

  if (host.kind === 'cursor') {
    writeCursorPreGate(decision);

    return;
  }

  const out = {
    hookSpecificOutput: {
      hookEventName: eventName,
      permissionDecision: decision.kind === 'deny' ? 'deny' : 'ask',
      permissionDecisionReason: `[tripwire:${decision.rule}] ${decision.message}`,
    },
  };

  process.stdout.write(`${JSON.stringify(out)}\n`);
};

// Tool names vary across hosts. Normalize Claude Code, Codex, Cursor, Pi, and
// Oh My Pi names to one canonical vocabulary before rules run.
const TOOL_NAMES: Readonly<Record<string, string>> = {
  bash: 'Bash',
  exec: 'CodeMode',
  shell: 'Bash',
  run_command: 'Bash',
  read: 'Read',
  read_file: 'Read',
  write: 'Write',
  write_file: 'Write',
  edit: 'Edit',
  edit_file: 'Edit',
  multiedit: 'Edit',
  apply_patch: 'Edit',
  webfetch: 'WebFetch',
  web_fetch: 'WebFetch',
  fetch: 'WebFetch',
  powershell: 'PowerShell',
  exec_command: 'ExecCommand',
  'functions.exec_command': 'ExecCommand',
  'functions.exec': 'CodeMode',
  python: 'Python',
  javascript: 'CodeRepl',
  typescript: 'CodeRepl',
  js_repl: 'StatefulCode',
  python_repl: 'StatefulCode',
  'functions.js_repl': 'StatefulCode',
};

const normalizeToolName = (name: string): string => TOOL_NAMES[name.toLowerCase()] ?? name;

type RuleFn = () => Decision;

class RuleExecutionError extends Data.TaggedError('RuleExecutionError')<{
  readonly cause: unknown;
}> {}

class HookInputParseError extends Data.TaggedError('HookInputParseError')<{
  readonly cause: unknown;
}> {}

const runRule = (name: string, fn: RuleFn, timeoutMs: number): Effect.Effect<Decision> =>
  Effect.gen(function* runRuleEffect() {
    const exit = yield* Effect.exit(
      Effect.try({ try: fn, catch: (cause) => new RuleExecutionError({ cause }) }).pipe(
        Effect.timeout(timeoutMs),
      ),
    );

    if (Exit.isSuccess(exit)) {
      return exit.value;
    }

    logError(name, Cause.pretty(exit.cause));

    return name === 'embedded-code'
      ? codeDeny('The code inspection rule failed or timed out.')
      : allow(name);
  });

interface Rule {
  readonly name: string;
  readonly fn: RuleFn;
}

const collectBashRules = (
  command: string,
  config: ResolvedConfig,
  options: BashAnalysisOptions,
  depth = 0,
  nested?: NestedCommands,
  inheritedWriter = false,
): Rule[] => {
  setReadAllowPaths(config.readProtect.allowPaths);

  if (depth > 8) {
    return [
      {
        name: 'embedded-code',
        fn: () => codeDeny('Nested process inspection exceeds its depth limit.'),
      },
    ];
  }

  const rules: Rule[] = [];

  const program =
    nested?.prepared(command, options.cwd) ??
    analyzeBash(command, {
      ...options,
      executionCarrierAliases: config.shell.executionCarrierAliases,
    });

  const shellRule = (name: string, evaluate: () => Decision): Rule => ({
    name,
    fn: () => applyShellBypass(program, evaluate()),
  });

  rules.push(
    {
      name: 'embedded-code',
      fn: () =>
        embeddedCode(program, codePolicy(config, options.cwd, depth, nested, inheritedWriter)),
    },
    shellRule('bash-deny', () => bashDeny(program, config.ruleActions)),
    shellRule('bash-git', () => bashGit(program, config.git, config.ruleActions)),
    shellRule('bash-scoped-rm', () => bashScopedRm(program, config.safePaths)),
    shellRule('bash-redirect', () => bashRedirect(program)),
    shellRule('bash-read-protect', () => bashReadProtect(program)),
    shellRule('bash-network-install', () => bashNetworkInstall(program)),
    shellRule('bash-tar-explosion', () => bashTarExplosion(program)),
    shellRule('tool-policy', () => toolPolicy(program, config.toolPolicies)),
    shellRule('config-custom', () =>
      configCustom(program, config.blockedCommands, config.allowedCommands),
    ),
  );

  return rules;
};

const codePolicy = (
  config: ResolvedConfig,
  cwd: string | null,
  depth = 0,
  nested = new NestedCommands(),
  inheritedWriter = false,
): CodePolicy => ({
  ...(inheritedWriter && {
    priorWriter: 'an enclosing inline operation',
    concurrentWriter: 'an enclosing inline operation',
  }),
  safePaths: config.safePaths,
  reviewedModules: config.inlineImports.reviewedModules,
  reads: nested.reads,
  cwd,
  prepareCommand: (command, commandCwd) =>
    nested.prepare(command, commandCwd, () =>
      analyzeBash(command, {
        cwd: commandCwd,
        executionCarrierAliases: config.shell.executionCarrierAliases,
      }),
    ),
  inspectCommand: (command, commandCwd, writer = false) =>
    nested.inspect(command, commandCwd, depth, writer, () =>
      runRulesSync(
        collectBashRules(command, config, { cwd: commandCwd }, depth + 1, nested, writer),
      ),
    ),
});

const collectExecutableToolRules = (
  tool: string,
  input: unknown,
  config: ResolvedConfig,
  cwd: string | null,
  context?: InspectionContext,
): Rule[] | undefined => {
  if (tool === 'StatefulCode') {
    return [
      {
        name: 'embedded-code',
        fn: () =>
          codeDeny(
            'Persistent REPL bindings cannot be verified by a stateless hook. Use a fresh interpreter process.',
          ),
      },
    ];
  }

  if (tool === 'ExecCommand') {
    const decoded = decodeExecInput(input);
    const commandCwd = Option.isSome(decoded) ? commandDirectory(cwd, decoded.value.workdir) : cwd;

    return Option.isSome(decoded)
      ? collectBashRules(decoded.value.cmd, config, { cwd: commandCwd })
      : [
          {
            name: 'embedded-code',
            fn: () => codeDeny('Executable tool input is missing its command.'),
          },
        ];
  }

  if (tool === 'CodeMode' && isBashInput(input)) {
    return 'code' in input
      ? [{ name: 'embedded-code', fn: () => codeDeny('Ambiguous command and code input.') }]
      : collectBashRules(input.command, config, { cwd });
  }

  if (
    tool === 'Python' ||
    tool === 'CodeRepl' ||
    tool === 'CodeMode' ||
    (tool === 'Bash' && !isBashInput(input))
  ) {
    const decoded = decodeCodeInput(input);

    if (Option.isNone(decoded)) {
      return [
        {
          name: 'embedded-code',
          fn: () => codeDeny('Executable tool input is missing its source text.'),
        },
      ];
    }

    const source = typeof decoded.value === 'string' ? decoded.value : decoded.value.code;

    return [
      {
        name: 'embedded-code',
        fn: () =>
          inspectCode(tool === 'Python' ? 'python' : 'typescript', source, {
            ...codePolicy(config, cwd),
            codeMode: tool === 'CodeMode',
            codeModeStore: context?.codeModeStore,
          }),
      },
    ];
  }

  return undefined;
};

const collectPreToolUseRules = (
  tool: string,
  input: unknown,
  config: ResolvedConfig,
  cwd: string | null,
  context?: InspectionContext,
): Rule[] => {
  setReadAllowPaths(config.readProtect.allowPaths);

  const executableRules = collectExecutableToolRules(tool, input, config, cwd, context);

  if (executableRules !== undefined) {
    return executableRules;
  }

  const rules: Rule[] = [];

  if (tool === 'PowerShell') {
    rules.push({
      name: 'powershell-unsupported',
      fn: () =>
        deny(
          'powershell-unsupported',
          'PowerShell commands are blocked because Tripwire cannot parse PowerShell grammar. Use the Bash tool, or add a PowerShell parser before you enable this tool.',
        ),
    });

    return rules;
  }

  if (tool === 'Bash' && isBashInput(input)) {
    const i: BashInput = input;

    return collectBashRules(i.command, config, { cwd });
  }

  if (tool === 'Read' && isReadInput(input)) {
    const i: ReadInput = input;
    rules.push({ name: 'read-protect', fn: () => readProtect(i) });

    return rules;
  }

  for (const target of fileWriteTargets(input)) {
    rules.push({
      name: 'path-protect',
      fn: () => pathProtect(target, { projectConfigEditable: true }),
    });

    if ('old_string' in target || 'content' in target) {
      rules.push({ name: 'lazy-code', fn: () => lazyCode(target) });
    }
  }

  return rules;
};

const collectPostToolUseRules = (): Rule[] => [];

// Repeating advisory hints show once per session. A deny or ask is never
// throttled, and a state-file problem lets the hint through.
const throttleHint = (decision: Decision, event: ResolvedHookEvent, tool: string): Decision =>
  decision.kind === 'warn' &&
  THROTTLED_HINT_RULES.has(decision.rule) &&
  !shouldEmitHint(decision.rule, { sessionId: event.session_id, cwd: event.cwd, tool })
    ? allow(decision.rule)
    : decision;

const runRules = (
  rules: readonly Rule[],
  timeoutMs: number,
  afterRule: (decision: Decision) => Decision = (decision) => decision,
): Effect.Effect<Decision> =>
  Effect.gen(function* runRulesEffect() {
    if (rules.length === 0) {
      return allow('no-rules');
    }

    const decisions: Decision[] = [];

    for (const r of rules) {
      decisions.push(afterRule(yield* runRule(r.name, r.fn, timeoutMs)));
    }

    return merge(decisions);
  });

const runRulesSync = (rules: readonly Rule[]): Decision => {
  if (rules.length === 0) {
    return allow('no-rules');
  }

  const decisions: Decision[] = [];

  for (const rule of rules) {
    try {
      decisions.push(rule.fn());
    } catch (cause) {
      logError(rule.name, cause);
      decisions.push(
        rule.name === 'embedded-code'
          ? codeDeny('The code inspection rule failed.')
          : allow(rule.name),
      );
    }
  }

  return merge(decisions);
};

const decide = (input: HookEvent, config: Config = {}, context?: InspectionContext): Decision => {
  const event = resolveHookEvent(input);
  const mergedConfig = mergeWithDefaults(config);
  const tool = normalizeToolName(event.tool_name ?? '');

  if (event.hook_event_name === 'PreToolUse') {
    return runRulesSync(
      collectPreToolUseRules(tool, event.tool_input, mergedConfig, event.cwd, context),
    );
  }

  if (event.hook_event_name === 'PostToolUse') {
    return runRulesSync(collectPostToolUseRules());
  }

  return allow('no-rules');
};

const decideBash = (command: string, config: Config, options: BashAnalysisOptions): Decision =>
  runRulesSync(
    collectBashRules(command, mergeWithDefaults(config), {
      ...options,
      cwd: commandDirectory(null, options.cwd),
    }),
  );

const handleAllow = (event: ResolvedHookEvent, decision: Decision, host: HookHost): void => {
  const eventName = event.hook_event_name;
  const tool = normalizeToolName(event.tool_name ?? '');

  if (eventName === 'PreToolUse' && tool === 'Bash') {
    if (decision.kind === 'warn') {
      writeWarn(event, decision, host);

      return;
    }

    writeAllow(host);

    return;
  }

  if (decision.kind === 'warn') {
    writeWarn(event, decision, host);

    return;
  }

  writeAllow(host);
};

// A broken config (bad JSON / unknown field / decode failure) silently dropping
// All custom policy is the dangerous case this guards. Fail closed: deny the
// Pending PreToolUse call with the decode error inline so the agent halts and
// The user sees it, rather than running on bare defaults unannounced.
const configErrorMessage = (error: string): string =>
  `tripwire config at ${CONFIG_PATH} failed to load, so ALL custom safety policy is ` +
  `inactive. Failing closed until it is fixed. Fix the JSON, then this clears on the next ` +
  `hook call. Restart any long-running consumer that caches the loaded config. Error: ${error}`;

const cursorEventNameFromArgs = (): string | undefined => {
  const index = process.argv.indexOf('--cursor-event');

  if (index !== -1) {
    return process.argv[index + 1] ?? '';
  }

  const value = process.argv.find((arg) => arg.startsWith('--cursor-event='));

  return value?.slice('--cursor-event='.length);
};

const isPrivateHookInvocation = (): boolean => process.argv.includes(PRIVATE_HOOK_FLAG);

const isAntigravityInvocation = (): boolean => process.argv.includes(ANTIGRAVITY_HOOK_FLAG);

const cursorHostFromArgs = (): HookHost => {
  if (isAntigravityInvocation()) {
    return { kind: 'antigravity', post: false };
  }

  const eventName = cursorEventNameFromArgs();

  return eventName === undefined ? NATIVE_HOST : cursorHost(eventName);
};

const writeHookFailure = (stage: string, batch = false): void => {
  const host = cursorHostFromArgs();

  if (batch) {
    writePreToolGate(
      'PreToolUse',
      deny(
        'tripwire-batch-error',
        `Tripwire batch input could not be processed (${stage}). Failing closed.`,
      ),
      host,
    );

    return;
  }

  if (host.kind === 'antigravity') {
    writePreToolGate(
      'PreToolUse',
      deny(
        'antigravity-hook-error',
        `Antigravity hook input could not be processed (${stage}). Failing closed.`,
      ),
      host,
    );

    return;
  }

  if (host.kind === 'cursor' && !host.post) {
    writeCursorPreGate(
      deny(
        'cursor-hook-error',
        `Cursor hook input could not be processed (${stage}). Failing closed.`,
      ),
    );

    return;
  }

  writeAllow(host);
};

const hookHostKey = (event: ResolvedHookEvent, host: HookHost): string => {
  if (host.kind === 'antigravity') {
    return 'antigravity';
  }

  if (host.kind === 'cursor') {
    return `cursor:${host.eventName}`;
  }

  return isCodex(event) ? 'codex' : 'native';
};

const mergedDecisions = (decisions: readonly Decision[]): Decision =>
  decisions.length === 1 ? (decisions[0] ?? allow('no-rules')) : merge(decisions);

type PreparedHookInput =
  | {
      readonly ok: true;
      readonly events: readonly ResolvedHookEvent[];
      readonly firstEvent: ResolvedHookEvent;
      readonly host: HookHost;
      readonly phase: string;
    }
  | { readonly ok: false };

const prepareHookInput = (input: unknown): Effect.Effect<PreparedHookInput> =>
  Effect.gen(function* prepareHookInputEffect() {
    const batchInput = Array.isArray(input);

    if (batchInput && !isPrivateHookInvocation()) {
      logError('decode', 'Batch hook input is only available through --tripwire-hook');
      writeHookFailure('unsupported batch input');

      return { ok: false };
    }

    let events: readonly ResolvedHookEvent[];
    let host: HookHost;

    if (batchInput) {
      const decodeExit = yield* Effect.exit(Schema.decodeEffect(HookEventBatchSchema)(input));

      if (Exit.isFailure(decodeExit)) {
        logError('decode', Cause.pretty(decodeExit.cause));
        writeHookFailure('unsupported batch event shape', true);

        return { ok: false };
      }

      events = decodeExit.value.map(resolveHookEvent);
      host = cursorHostFromArgs();
    } else {
      const normalized = normalizeHookInput(
        input,
        cursorEventNameFromArgs(),
        isAntigravityInvocation(),
      );

      const decodeExit = yield* Effect.exit(
        Schema.decodeUnknownEffect(HookEventSchema)(normalized.event),
      );

      if (Exit.isFailure(decodeExit)) {
        logError('decode', Cause.pretty(decodeExit.cause));
        writeHookFailure('unsupported event shape');

        return { ok: false };
      }

      events = [resolveHookEvent(decodeExit.value)];
      ({ host } = normalized);
    }

    const [firstEvent] = events;

    if (firstEvent === undefined) {
      writeHookFailure('empty batch', true);

      return { ok: false };
    }

    const phase = firstEvent.hook_event_name;
    const hostKey = hookHostKey(firstEvent, host);

    if (events.some((event) => event.hook_event_name !== phase)) {
      logError('decode', 'Batch hook input mixes event phases');
      writeHookFailure('mixed event phases', true);

      return { ok: false };
    }

    if (events.some((event) => hookHostKey(event, host) !== hostKey)) {
      logError('decode', 'Batch hook input mixes hosts');
      writeHookFailure('mixed hosts', true);

      return { ok: false };
    }

    return { ok: true, events, firstEvent, host, phase };
  });

const hostLabel = (event: ResolvedHookEvent, host: HookHost): string => {
  if (host.kind === 'antigravity') {
    return 'antigravity';
  }

  if (host.kind === 'cursor') {
    return 'cursor';
  }

  return isCodex(event) ? 'codex' : 'native';
};

const logDecision = (
  config: LogConfig | undefined,
  decision: Decision,
  event: ResolvedHookEvent,
  host: HookHost,
): void => {
  recordDecision(config, decision, {
    host: hostLabel(event, host),
    tool: normalizeToolName(event.tool_name ?? ''),
    toolInput: event.tool_input,
    cwd: event.cwd,
    sessionId: event.session_id,
  });
};

const program = Effect.gen(function* tripwireProgram() {
  const configLoad = yield* loadConfigResult();
  const raw = yield* Effect.promise(readStdin);

  const parseExit = yield* Effect.exit(
    Effect.try({
      try: () => JSON.parse(raw) as unknown,
      catch: (cause) => new HookInputParseError({ cause }),
    }),
  );

  if (Exit.isFailure(parseExit)) {
    logError('parse', Cause.pretty(parseExit.cause));
    writeHookFailure('invalid JSON');

    return;
  }

  const prepared = yield* prepareHookInput(parseExit.value);

  if (!prepared.ok) {
    return;
  }

  const { events, firstEvent, host, phase } = prepared;

  if (phase === 'PreToolUse') {
    if (!configLoad.ok) {
      const failure = deny('config-error', configErrorMessage(configLoad.error));

      logDecision(undefined, failure, firstEvent, host);
      writePreToolGate(phase, failure, host);

      return;
    }

    const decisions: Decision[] = [];

    for (const event of events) {
      const tool = normalizeToolName(event.tool_name ?? '');
      decisions.push(
        yield* runRules(
          collectPreToolUseRules(tool, event.tool_input, configLoad.config, event.cwd),
          RULE_TIMEOUT_MS,
          (decision) => throttleHint(decision, event, tool),
        ),
      );
    }

    const decision = mergedDecisions(decisions);

    logDecision(configLoad.config.log, decision, firstEvent, host);

    if (decision.kind === 'deny' || decision.kind === 'ask') {
      writePreToolGate(phase, decision, host);

      return;
    }

    handleAllow(firstEvent, decision, host);

    return;
  }

  if (phase === 'PostToolUse') {
    writeAllow(host);

    return;
  }

  writeAllow(host);
});

const handled = program.pipe(
  Effect.catchCause((cause) =>
    Effect.sync(() => {
      logError('dispatch-fatal', Cause.pretty(cause));
      writeHookFailure('dispatcher failure');
    }),
  ),
);

const runHook = (): void => {
  BunRuntime.runMain(handled);
};

if (import.meta.main) {
  runHook();
}

export {
  collectPostToolUseRules,
  collectPreToolUseRules,
  decide,
  decideBash,
  normalizeToolName,
  runHook,
  runRules,
  runRulesSync,
};
