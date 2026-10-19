import * as bunTest from 'bun:test';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { parseJsonRecord, recordField } from '../support/json';

// The dispatcher runs as a child process with a fictional home and a fake
// Betterleaks executable, so the test sees the exact host response.

let home = '';

bunTest.beforeEach(() => {
  home = mkdtempSync(path.join(tmpdir(), 'tripwire-scan-home-'));
});

bunTest.afterEach(() => {
  rmSync(home, { force: true, recursive: true });
});

const installScanner = (report: unknown): void => {
  const executable = path.join(home, 'fake-betterleaks');
  const reportFile = path.join(home, 'report.json');
  writeFileSync(reportFile, JSON.stringify(report));
  writeFileSync(executable, `#!/bin/sh\ncat >/dev/null\ncat ${JSON.stringify(reportFile)}\n`);
  chmodSync(executable, 0o755);
  const configDir = path.join(home, '.config', 'tripwire');
  Bun.spawnSync(['mkdir', '-p', configDir]);
  writeFileSync(
    path.join(configDir, 'config.json'),
    JSON.stringify({ secretScanner: { executable, timeoutMs: 10_000 } }),
  );
};

const runPostTool = (stdout: string, extra: Record<string, unknown> = {}) => {
  const proc = Bun.spawnSync(
    [process.execPath, new URL('../../src/dispatch.ts', import.meta.url).pathname],
    {
      env: { ...process.env, HOME: home },
      stdin: new TextEncoder().encode(
        JSON.stringify({
          hook_event_name: 'PostToolUse',
          tool_name: 'Bash',
          tool_response: { stdout },
          ...extra,
        }),
      ),
      stdout: 'pipe',
      stderr: 'pipe',
    },
  );

  bunTest.expect(proc.exitCode).toBe(0);

  return { text: proc.stdout.toString(), json: parseJsonRecord(proc.stdout.toString()) };
};

const finding = (secret: string) => ({
  RuleID: 'generic-test',
  Description: 'Synthetic test rule',
  StartLine: 1,
  EndLine: 1,
  Secret: secret,
  Match: secret,
});

bunTest.describe('post-tool secret findings', () => {
  bunTest.test('a Claude Code block carries the redacted text once, in reason only', () => {
    const secret = 'synthetic-value-for-block';
    installScanner([finding(secret), finding(secret), finding(secret)]);

    const { text, json } = runPostTool(`first ${secret}\nUNIQUE_LINE ${secret}\nlast ${secret}`);

    bunTest.expect(json['decision']).toBe('block');
    bunTest.expect(Object.keys(json).toSorted()).toEqual(['continue', 'decision', 'reason']);
    bunTest.expect(text).not.toContain(secret);
    bunTest.expect(text.split('UNIQUE_LINE').length - 1).toBe(1);
    bunTest.expect(text).not.toContain('[[');
  });

  bunTest.test('Codex block output has the same single-reason shape', () => {
    const secret = 'synthetic-value-for-codex';
    installScanner([finding(secret)]);

    const { json } = runPostTool(`UNIQUE_LINE ${secret}`, { turn_id: 'turn-synthetic' });

    bunTest.expect(Object.keys(json).toSorted()).toEqual(['continue', 'decision', 'reason']);
    bunTest.expect(String(json['reason']).split('UNIQUE_LINE')).toHaveLength(2);
  });

  bunTest.test('oversized output is allowed with a visible secret-scanner-skipped warning', () => {
    installScanner([]);

    const { json } = runPostTool('x'.repeat(4 * 1024 * 1024 + 1));
    const output = recordField(json, 'hookSpecificOutput');

    bunTest.expect(json['decision']).toBeUndefined();
    bunTest.expect(json['continue']).toBe(true);
    bunTest.expect(output?.['hookEventName']).toBe('PostToolUse');
    bunTest.expect(String(output?.['additionalContext'])).toContain('secret-scanner-skipped');
  });
});
