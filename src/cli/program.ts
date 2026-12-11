#!/usr/bin/env bun
// CLI commands for testing policy and installing agent integrations.
// Usage examples:
//   Bun src/main.ts test 'rm -rf /etc'
//   Bun src/main.ts test --tool=Read --path=.env
//   Bun src/main.ts test --post --tool=Bash --stdout='ghp_<token>'
//   Bun src/main.ts install claude
//   Bun src/main.ts install codex
//   Bun src/main.ts install cursor
//   Bun src/main.ts install pi
//   Bun src/main.ts install all

import pathModule from 'node:path';

import { BunServices } from '@effect/platform-bun';
import { Effect, Option } from 'effect';
import { Argument, Command, Flag } from 'effect/cli';

import pkg from '../../package.json' with { type: 'json' };
import { currentEnvironment } from '../lib/environment';
import {
  installAll,
  installAntigravity,
  installClaude,
  installCodex,
  installCursor,
  installOhMyPi,
  installPi,
} from '../lib/install';
import { runCheckedScript } from './run-script';
import { runStats } from './stats';

const hookCommand = (): string[] => {
  const isBunCli = /(?:^|[/\\])bun(?:\.exe)?$/iu.test(process.execPath);

  if (isBunCli) {
    const modulePath = import.meta.filename;

    if (pathModule.basename(modulePath) === 'tripwire.js') {
      return [process.execPath, modulePath, '--tripwire-hook'];
    }

    const entryPath = pathModule.join(import.meta.dirname, '..', 'main.ts');

    return [process.execPath, entryPath, '--tripwire-hook'];
  }

  return [process.execPath, '--tripwire-hook'];
};

const shellArgument = (value: string): string =>
  /^[A-Za-z0-9_/:=.,+@%-]+$/u.test(value) ? value : `'${value.replaceAll("'", String.raw`'\''`)}'`;

const hookCommandText = (): string =>
  hookCommand()
    .map((value) => shellArgument(value))
    .join(' ');

interface BuiltEvent {
  hook_event_name: string;
  tool_name: string;
  cwd: string;
  session_id: string;
  tool_input?: unknown;
  tool_response?: unknown;
}

const buildToolInput = (
  tool: string,
  command: string | undefined,
  path: string | undefined,
  content: string | undefined,
) => {
  if (tool === 'Bash') {
    return { command: command ?? '' };
  }

  if (tool === 'Read') {
    return { file_path: path ?? '' };
  }

  if (tool === 'Write') {
    return { file_path: path ?? '', content: content ?? '' };
  }

  if (tool === 'MultiEdit') {
    return { file_path: path ?? '', edits: [{ old_string: '', new_string: content ?? '' }] };
  }

  if (tool === 'Edit') {
    return { file_path: path ?? '', old_string: '', new_string: content ?? '' };
  }

  return null;
};

interface EventParams {
  readonly tool: string;
  readonly post: boolean;
  readonly command: string | undefined;
  readonly path: string | undefined;
  readonly stdout: string | undefined;
  readonly stderr: string | undefined;
  readonly content: string | undefined;
}

const buildEvent = (params: EventParams): BuiltEvent => {
  const { tool, post, command, path, stdout, stderr, content } = params;
  const eventName = post ? 'PostToolUse' : 'PreToolUse';
  const toolInput = buildToolInput(tool, command, path, content);

  const event: BuiltEvent = {
    hook_event_name: eventName,
    tool_name: tool,
    cwd: process.cwd(),
    session_id: 'tripwire-cli-test',
    ...(toolInput !== null && { tool_input: toolInput }),
  };

  if (post) {
    event.tool_response =
      tool === 'Bash' ? { stdout: stdout ?? '', stderr: stderr ?? '' } : { content: content ?? '' };
  }

  return event;
};

const prettyJson = (output: string): string => {
  try {
    return JSON.stringify(JSON.parse(output) as unknown, null, 2);
  } catch {
    return output;
  }
};

const runTest = (config: {
  readonly command: string | undefined;
  readonly content: string | undefined;
  readonly path: string | undefined;
  readonly post: boolean;
  readonly stderr: string | undefined;
  readonly stdout: string | undefined;
  readonly tool: string;
}): Effect.Effect<void> =>
  Effect.sync(() => {
    const { command, content, path, post, stderr, stdout, tool } = config;
    const event = buildEvent({ tool, post, command, path, stdout, stderr, content });

    const result = Bun.spawnSync(hookCommand(), {
      stdin: new TextEncoder().encode(JSON.stringify(event)),
      timeout: 10_000,
      env: { ...currentEnvironment(), TRIPWIRE_LOG: '0' },
      stdout: 'pipe',
      stderr: 'pipe',
    });

    if (result.exitCode !== 0) {
      const errorOutput = new TextDecoder().decode(result.stderr);
      process.stderr.write(`error: ${errorOutput}\n`);
      process.exit(1);
    }

    const output = new TextDecoder().decode(result.stdout);
    process.stdout.write(`${prettyJson(output)}\n`);
  });

const testCommand = Command.make(
  'test',
  {
    command: Argument.String('command').pipe(
      Argument.optional,
      Argument.withDescription('Command to test (for Bash tool)'),
    ),
    content: Flag.String('content').pipe(
      Flag.optional,
      Flag.withDescription('Content for Write/Edit tools'),
    ),
    path: Flag.String('path').pipe(
      Flag.optional,
      Flag.withDescription('File path for Read/Write/Edit tools'),
    ),
    post: Flag.Boolean('post').pipe(
      Flag.withDefault(false),
      Flag.withDescription('Test PostToolUse instead of PreToolUse'),
    ),
    stderr: Flag.String('stderr').pipe(
      Flag.optional,
      Flag.withDescription('Stderr for PostToolUse Bash'),
    ),
    stdout: Flag.String('stdout').pipe(
      Flag.optional,
      Flag.withDescription('Stdout for PostToolUse Bash'),
    ),
    tool: Flag.String('tool').pipe(
      Flag.withDefault('Bash'),
      Flag.withDescription('Tool name (Bash, Read, Write, Edit, MultiEdit)'),
    ),
  },
  ({ command, content, path, post, stderr, stdout, tool }) =>
    runTest({
      command: Option.getOrUndefined(command),
      content: Option.getOrUndefined(content),
      path: Option.getOrUndefined(path),
      post,
      stderr: Option.getOrUndefined(stderr),
      stdout: Option.getOrUndefined(stdout),
      tool,
    }),
).pipe(Command.withDescription('Test a synthetic hook event'));

const runInstall = (target: string): Effect.Effect<void> =>
  Effect.gen(function* runInstallEffect() {
    if (
      !['claude', 'codex', 'cursor', 'antigravity', 'agy', 'pi', 'oh-my-pi', 'omp', 'all'].includes(
        target,
      )
    ) {
      process.stderr.write(`error: unknown target "${target}"\n`);
      process.stderr.write(
        'Valid targets: claude, codex, cursor, antigravity, pi, oh-my-pi, all\n',
      );
      process.exit(1);
    }

    let results: {
      readonly target: string;
      readonly result: { readonly success: boolean; readonly message: string };
    }[];

    const installOptions = { hookCommand: hookCommandText() };

    switch (target) {
      case 'claude': {
        const result = yield* Effect.promise(() => installClaude(installOptions));
        results = [{ target: 'claude', result }];
        break;
      }

      case 'codex': {
        const result = yield* Effect.promise(() => installCodex(installOptions));
        results = [{ target: 'codex', result }];
        break;
      }

      case 'pi': {
        const result = yield* Effect.promise(() => installPi(installOptions));
        results = [{ target: 'pi', result }];
        break;
      }

      case 'oh-my-pi':
      case 'omp': {
        const result = yield* Effect.promise(() => installOhMyPi(installOptions));
        results = [{ target: 'oh-my-pi', result }];
        break;
      }

      case 'cursor': {
        const result = yield* Effect.promise(() => installCursor(installOptions));
        results = [{ target: 'cursor', result }];
        break;
      }

      case 'antigravity':
      case 'agy': {
        const result = yield* Effect.promise(() => installAntigravity(installOptions));
        results = [{ target: 'antigravity', result }];
        break;
      }

      case 'all': {
        const installResults = yield* Effect.promise(() => installAll(installOptions));
        results = installResults.map((r) => ({ target: r.target, result: r }));
        break;
      }

      default: {
        results = [];
        break;
      }
    }

    let hasFailure = false;

    for (const { target: t, result: r } of results) {
      if (r.success) {
        const symbol = r.message.startsWith('Already configured') ? '⊙' : '✓';
        process.stdout.write(`${symbol} [${t}] ${r.message}\n`);
      } else {
        process.stderr.write(`✗ [${t}] ${r.message}\n`);
        hasFailure = true;
      }
    }

    if (hasFailure) {
      process.exit(1);
    }
  });

const installCommand = Command.make(
  'install',
  {
    target: Argument.String('target').pipe(
      Argument.withDescription(
        'Target agent (claude, codex, cursor, antigravity, pi, oh-my-pi, or all)',
      ),
    ),
  },
  ({ target }) => runInstall(target),
).pipe(Command.withDescription('Install tripwire hooks for AI agents'));

const checkedScriptPath = Argument.String('script').pipe(
  Argument.withDescription('Bash script file to inspect and execute from the checked bytes'),
);

const checkedScriptArguments = Argument.String('argument').pipe(
  Argument.variadic(),
  Argument.withDescription('Arguments passed to the script after --'),
);

const runScriptCommand = Command.make(
  'run-script',
  { script: checkedScriptPath, trailingArguments: checkedScriptArguments },
  ({ script, trailingArguments }) => runCheckedScript(script, trailingArguments),
).pipe(
  Command.withDescription('Inspect one script snapshot, then execute those exact bytes with Bash'),
);

const statsCommand = Command.make(
  'stats',
  {
    file: Flag.String('file').pipe(
      Flag.optional,
      Flag.withDescription('Decision log to read (default: the configured log path)'),
    ),
    json: Flag.Boolean('json').pipe(Flag.withDefault(false), Flag.withDescription('Print JSON')),
    since: Flag.String('since').pipe(
      Flag.withDefault('24h'),
      Flag.withDescription('Window such as 30m, 24h, or 7d'),
    ),
  },
  ({ file, json, since }) => runStats({ file: Option.getOrUndefined(file), json, since }),
).pipe(Command.withDescription('Summarise logged ask, deny, and warn decisions by rule'));

const app = Command.make('tripwire').pipe(
  Command.withDescription('Opinionated hooks dispatcher for AI coding agents'),
  Command.withSubcommands([testCommand, installCommand, runScriptCommand, statsCommand]),
);

const program = Command.run(app, { version: pkg.version });

const runCli = async (): Promise<void> => {
  try {
    await Effect.runPromise(program.pipe(Effect.provide(BunServices.layer)));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
};

if (import.meta.main) {
  await runCli();
}

export { runCli as runCliProgram };
