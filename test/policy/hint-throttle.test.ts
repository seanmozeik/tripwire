import * as bunTest from 'bun:test';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  writeFileSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import {
  HINT_TTL_MS,
  THROTTLED_HINT_RULES,
  shouldEmitHint,
  stateFileName,
} from '../../src/lib/hint-throttle';

const z = (value: unknown): Record<string, number> =>
  typeof value === 'object' && value !== null ? Object.fromEntries(Object.entries(value)) : {};

let dir = '';

bunTest.beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'tripwire-hint-test-'));
});

bunTest.afterEach(() => {
  chmodSync(dir, 0o700);
  rmSync(dir, { recursive: true, force: true });
});

bunTest.describe('hint throttle', () => {
  bunTest.test('emits once per session and rule', () => {
    const options = { dir, now: () => 1000 };

    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's1' }, options)).toBe(true);
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's1' }, options)).toBe(false);
    bunTest.expect(shouldEmitHint('consider-fd', { sessionId: 's1' }, options)).toBe(true);
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's2' }, options)).toBe(true);
  });

  bunTest.test('falls back to cwd and tool without a session id', () => {
    const options = { dir, now: () => 1000 };
    const scope = { cwd: '/synthetic/project', tool: 'Bash' };

    bunTest.expect(shouldEmitHint('consider-rg', scope, options)).toBe(true);
    bunTest.expect(shouldEmitHint('consider-rg', scope, options)).toBe(false);
    bunTest
      .expect(shouldEmitHint('consider-rg', { ...scope, cwd: '/synthetic/other' }, options))
      .toBe(true);
  });

  bunTest.test('emits again after the ttl', () => {
    let now = 1000;
    const options = { dir, now: () => now };

    bunTest.expect(shouldEmitHint('consider-dust', { sessionId: 's' }, options)).toBe(true);
    now += HINT_TTL_MS - 1;
    bunTest.expect(shouldEmitHint('consider-dust', { sessionId: 's' }, options)).toBe(false);
    now += 2;
    bunTest.expect(shouldEmitHint('consider-dust', { sessionId: 's' }, options)).toBe(true);
  });

  bunTest.test('caps the state size and drops the oldest entries', () => {
    let now = 1000;
    const options = { dir, now: () => now, maxEntries: 3 };

    for (let index = 0; index < 5; index += 1) {
      now += 1;
      shouldEmitHint('consider-rg', { sessionId: `s${index}` }, options);
    }

    const state = z(JSON.parse(readFileSync(path.join(dir, stateFileName()), 'utf8')));

    bunTest.expect(Object.keys(state)).toHaveLength(3);
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's0' }, options)).toBe(true);
  });

  bunTest.test('writes a private state file', () => {
    shouldEmitHint('consider-rg', { sessionId: 's' }, { dir, now: () => 1 });

    bunTest.expect(statSync(path.join(dir, stateFileName())).mode & 0o777).toBe(0o600);
  });

  bunTest.test('fails open when the state file is corrupt or the directory is unwritable', () => {
    const corrupt = { dir, now: () => 1 };

    shouldEmitHint('consider-rg', { sessionId: 's' }, corrupt);
    writeFileSync(path.join(dir, stateFileName()), '{not json');
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 'fresh' }, corrupt)).toBe(true);

    const missing = { dir: path.join(dir, 'file', 'nested'), now: () => 1 };

    writeFileSync(path.join(dir, 'file'), 'x');
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's' }, missing)).toBe(true);
    bunTest.expect(shouldEmitHint('consider-rg', { sessionId: 's' }, missing)).toBe(true);
  });

  bunTest.test('lists only advisory hint rules, never a deny rule', () => {
    bunTest
      .expect([...THROTTLED_HINT_RULES].toSorted())
      .toEqual(
        [
          'consider-bun-info',
          'consider-dust',
          'consider-fd',
          'consider-duf',
          'consider-procs',
          'consider-rg',
          'reviewed-module-unpinned',
          'rg-r-is-replace',
        ].toSorted(),
      );
  });
});

const hook = (command: string, sessionId: string, tmp: string): string => {
  const event = {
    cwd: tmp,
    session_id: sessionId,
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command },
  };

  const proc = Bun.spawnSync(
    [process.execPath, new URL('../../src/dispatch.ts', import.meta.url).pathname],
    {
      stdin: new TextEncoder().encode(JSON.stringify(event)),
      stdout: 'pipe',
      stderr: 'pipe',
      env: { ...process.env, TMPDIR: tmp, HOME: tmp },
    },
  );

  return proc.stdout.toString();
};

const writeConfig = (tmp: string): void => {
  mkdirSync(path.join(tmp, '.config', 'tripwire'), { recursive: true });
  writeFileSync(
    path.join(tmp, '.config', 'tripwire', 'config.json'),
    JSON.stringify({
      toolPolicies: [
        {
          rule: 'consider-rg',
          executables: ['grep'],
          action: 'warn',
          message: 'Synthetic rg hint.',
        },
        {
          rule: 'use-synthetic-tool',
          executables: ['legacy-tool'],
          action: 'deny',
          message: 'Synthetic deny.',
        },
      ],
    }),
  );
};

bunTest.describe('hint throttle in the hook', () => {
  bunTest.test('shows a hint once per session and never throttles a deny', () => {
    writeConfig(dir);

    bunTest.expect(hook('grep foo file', 'a', dir)).toContain('Synthetic rg hint.');
    bunTest.expect(hook('grep foo file', 'a', dir)).not.toContain('Synthetic');
    bunTest.expect(hook('grep foo file', 'b', dir)).toContain('Synthetic rg hint.');

    for (let index = 0; index < 2; index += 1) {
      bunTest.expect(hook('legacy-tool run', 'a', dir)).toContain('Synthetic deny.');
    }
  });
});
