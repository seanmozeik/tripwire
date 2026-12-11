import * as bunTest from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { normalizeHookInput } from '../src/lib/cursor';
import { parseJsonRecord } from './support/json';

const dispatchAntigravity = (payload: unknown, home: string, passFlag = true) => {
  const args = [
    process.execPath,
    new URL('../src/dispatch.ts', import.meta.url).pathname,
    ...(passFlag ? ['--antigravity'] : []),
  ];

  const proc = Bun.spawnSync(args, {
    env: { ...process.env, HOME: home, TRIPWIRE_LOG: '0' },
    stdin: new TextEncoder().encode(JSON.stringify(payload)),
    stdout: 'pipe',
    stderr: 'pipe',
  });

  bunTest.expect(proc.exitCode).toBe(0);

  return parseJsonRecord(proc.stdout.toString());
};

bunTest.describe('Antigravity hook normalization', () => {
  bunTest.test('normalizes run_command, read_file, write_file, and edit_file payloads', () => {
    const bash = normalizeHookInput({
      conversationId: 'conv-1',
      cwd: '/repo',
      hookEventName: 'PreToolUse',
      toolCall: { id: 't1', name: 'run_command', args: { CommandLine: 'git status' } },
    });

    bunTest.expect(bash.host).toEqual({ kind: 'antigravity', post: false });
    bunTest
      .expect(bash.event)
      .toMatchObject({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command: 'git status' },
        cwd: '/repo',
        session_id: 'conv-1',
        tool_use_id: 't1',
      });

    const read = normalizeHookInput({
      workspacePaths: ['/repo'],
      hookEventName: 'PreToolUse',
      toolCall: { id: 't2', name: 'read_file', args: { Path: '/repo/.env' } },
    });

    bunTest
      .expect(read.event)
      .toMatchObject({ tool_name: 'Read', tool_input: { file_path: '/repo/.env' }, cwd: '/repo' });

    const edit = normalizeHookInput({
      cwd: '/repo',
      hookEventName: 'PreToolUse',
      toolCall: {
        id: 't3',
        name: 'edit_file',
        args: {
          Path: '/repo/src/app.ts',
          Edits: [{ Target: 'const a = 1;', Replacement: '// TODO: rest of code' }],
        },
      },
    });

    bunTest
      .expect(edit.event)
      .toMatchObject({
        tool_name: 'Edit',
        tool_input: {
          file_path: '/repo/src/app.ts',
          edits: [{ old_string: 'const a = 1;', new_string: '// TODO: rest of code' }],
        },
      });
  });
});

bunTest.describe('Antigravity hook dispatch', () => {
  let home = '';

  bunTest.beforeEach(async () => {
    home = await mkdtemp(path.join(tmpdir(), 'tripwire-agy-'));
  });

  bunTest.afterEach(async () => {
    await rm(home, { force: true, recursive: true });
  });

  bunTest.test('returns protojson allow for safe run_command', () => {
    const out = dispatchAntigravity(
      {
        conversationId: 'conv-1',
        cwd: '/repo',
        hookEventName: 'PreToolUse',
        toolCall: { id: 't1', name: 'run_command', args: { CommandLine: 'git status' } },
      },
      home,
    );

    bunTest.expect(out).toEqual({ decision: 'allow' });
  });

  bunTest.test('returns protojson deny for dangerous run_command', () => {
    const out = dispatchAntigravity(
      {
        conversationId: 'conv-1',
        cwd: '/repo',
        hookEventName: 'PreToolUse',
        toolCall: { id: 't2', name: 'run_command', args: { CommandLine: 'rm -rf /' } },
      },
      home,
    );

    bunTest.expect(out['decision']).toBe('deny');
    bunTest.expect(String(out['reason'])).toContain('[tripwire:');
  });

  bunTest.test('blocks read_file on .env and auto-detects without --antigravity flag', () => {
    const out = dispatchAntigravity(
      {
        conversationId: 'conv-1',
        cwd: '/repo',
        hookEventName: 'PreToolUse',
        toolCall: { id: 't3', name: 'read_file', args: { Path: '/repo/.env' } },
      },
      home,
      false,
    );

    bunTest.expect(out['decision']).toBe('deny');
    bunTest.expect(String(out['reason'])).toContain('[tripwire:');
  });

  bunTest.test('returns empty object for PostToolUse', () => {
    const out = dispatchAntigravity(
      {
        conversationId: 'conv-1',
        cwd: '/repo',
        hookEventName: 'PostToolUse',
        toolCall: { id: 't4', name: 'run_command', args: { CommandLine: 'echo ok' } },
      },
      home,
    );

    bunTest.expect(out).toEqual({});
  });
});
