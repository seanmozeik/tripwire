import * as bunTest from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Schema } from 'effect';

import { decide } from '../src/dispatch';
import { normalizeHookInput } from '../src/lib/cursor';
import { HookEventSchema } from '../src/lib/event';

bunTest.test(
  'exec_command uses workdir for protected relative targets and falls back to event cwd',
  () => {
    const root = mkdtempSync(path.join(tmpdir(), 'tripwire-exec-workdir-'));
    const protectedDirectory = path.join(root, 'protected');
    const ordinaryDirectory = path.join(root, 'ordinary');

    try {
      mkdirSync(protectedDirectory);
      mkdirSync(ordinaryDirectory);
      writeFileSync(path.join(protectedDirectory, '.env'), 'fixture');
      symlinkSync('.env', path.join(protectedDirectory, 'output'));

      for (const toolName of ['exec_command', 'functions.exec_command']) {
        for (const fixture of [
          { cwd: ordinaryDirectory, workdir: protectedDirectory, expected: 'deny' },
          { cwd: protectedDirectory, workdir: ordinaryDirectory, expected: 'allow' },
          { cwd: protectedDirectory, expected: 'deny' },
          { cwd: ordinaryDirectory, expected: 'allow' },
        ] as const) {
          const result = decide({
            hook_event_name: 'PreToolUse',
            tool_name: toolName,
            cwd: fixture.cwd,
            tool_input: {
              cmd: 'python3 -c \'open("output", "w").write("value")\'',
              ...('workdir' in fixture && { workdir: fixture.workdir }),
            },
          });

          bunTest.expect(result.kind).toBe(fixture.expected);
        }
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  },
);

const inspectNormalized = (input: unknown, hint?: string): string => {
  const normalized = normalizeHookInput(input, hint);

  return decide(Schema.decodeUnknownSync(HookEventSchema)(normalized.event)).kind;
};

bunTest.test(
  'host shell workdirs survive normalization without choosing between conflicting fields',
  () => {
    const command = 'python3 -c \'import os;os.remove("note.txt")\'';

    const cursor = (cwd: string, working: string) =>
      inspectNormalized(
        { cwd, tool_name: 'Shell', tool_input: { command, working_directory: working } },
        'preToolUse',
      );

    const antigravity = (
      cwd: string | undefined,
      Cwd: string | undefined,
      workspacePaths: string[],
    ) =>
      inspectNormalized({
        cwd,
        workspacePaths,
        hookEventName: 'PreToolUse',
        toolCall: { name: 'run_command', args: { CommandLine: command, Cwd } },
      });

    bunTest.expect(cursor('', '/tmp')).toBe('allow');
    bunTest.expect(cursor('', '/')).toBe('deny');
    bunTest.expect(cursor('/tmp', '/')).toBe('deny');
    bunTest.expect(cursor('/', '/tmp')).toBe('deny');
    bunTest.expect(cursor('', '')).toBe('deny');
    bunTest.expect(cursor('', 'relative')).toBe('deny');
    bunTest.expect(cursor('/tmp', '/tmp/.')).toBe('allow');
    bunTest.expect(antigravity(undefined, '/tmp', ['/'])).toBe('allow');
    bunTest.expect(antigravity(undefined, '/', ['/tmp'])).toBe('deny');
    bunTest.expect(antigravity('/', '/tmp', [])).toBe('deny');
    bunTest.expect(antigravity(undefined, undefined, ['/tmp', '/'])).toBe('deny');
    bunTest.expect(antigravity(undefined, undefined, ['/tmp'])).toBe('allow');
    bunTest
      .expect(
        inspectNormalized({ command, cwd: '', working_directory: '/tmp' }, 'beforeShellExecution'),
      )
      .toBe('allow');
    bunTest
      .expect(
        inspectNormalized({ command: "python3 -c 'print(42)'", cwd: '' }, 'beforeShellExecution'),
      )
      .toBe('allow');
  },
);

const check = (cwd: string, workdir: string): string =>
  decide({
    hook_event_name: 'PreToolUse',
    tool_name: 'functions.exec_command',
    cwd,
    tool_input: { cmd: 'node -e \'require("fs").readFileSync("note")\'', workdir },
  }).kind;

bunTest.test('relative exec_command workdirs start at the event directory', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'tripwire-workdir-relative-'));

  try {
    mkdirSync(path.join(root, 'somewhere'));
    mkdirSync(path.join(root, 'ordinary'));
    symlinkSync('.env', path.join(root, 'somewhere', 'note'));

    bunTest.expect(check(root, './ordinary')).toBe('allow');
    bunTest.expect(check(root, './somewhere')).toBe('deny');
    bunTest.expect(check('', './ordinary')).toBe('deny');
    bunTest.expect(check('', path.join(root, 'ordinary'))).toBe('allow');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
