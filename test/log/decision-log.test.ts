import * as bunTest from 'bun:test';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Effect } from 'effect';

import { parseRecords, parseSince, summarise } from '../../src/cli/stats';
import { getDefaultConfig, loadConfigResult } from '../../src/lib/config';
import { allow, deny, warn } from '../../src/lib/decision';
import { MAX_LOG_BYTES, buildRecord, recordDecision } from '../../src/lib/decision-log';

const entry = new URL('../../src/main.ts', import.meta.url).pathname;

let root = '';
let file = '';

const event = (toolInput: unknown, tool = 'Bash') => ({
  host: 'native',
  tool,
  toolInput,
  cwd: '/work/fictional',
  sessionId: 'session-1',
});

const lines = (target = file): Record<string, unknown>[] =>
  readFileSync(target, 'utf8')
    .trim()
    .split('\n')
    .map((line): Record<string, unknown> => {
      const value: unknown = JSON.parse(line);

      return typeof value === 'object' && value !== null
        ? Object.fromEntries(Object.entries(value))
        : {};
    });

const load = (log: unknown) => {
  const config = path.join(root, 'config.json');

  writeFileSync(config, JSON.stringify({ log }));

  return Effect.runPromise(loadConfigResult(config));
};

const hook = (home: string, env: Record<string, string>, command: string) =>
  Bun.spawnSync([process.execPath, entry, '--tripwire-hook'], {
    env: { HOME: home, PATH: path.dirname(process.execPath), ...env },
    stdin: new TextEncoder().encode(
      JSON.stringify({
        hook_event_name: 'PreToolUse',
        tool_name: 'Bash',
        tool_input: { command },
        cwd: root,
        session_id: 's-1',
      }),
    ),
    stdout: 'pipe',
    stderr: 'pipe',
  });

bunTest.beforeEach(() => {
  root = mkdtempSync(path.join(tmpdir(), 'tripwire-log-'));
  file = path.join(root, 'state', 'decisions.jsonl');
});

bunTest.afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

bunTest.describe('decision log writer', () => {
  bunTest.test('writes one line for a deny and creates the directory', () => {
    recordDecision(
      { enabled: true, path: file },
      deny('no-rm', 'blocked'),
      event({ command: 'rm -rf build' }),
    );

    const [record] = lines();

    bunTest
      .expect(record)
      .toMatchObject({
        host: 'native',
        tool: 'Bash',
        decision: 'deny',
        rule: 'no-rm',
        command: 'rm -rf build',
        cwd: '/work/fictional',
        session_id: 'session-1',
      });
    bunTest.expect(typeof record?.['ts']).toBe('string');
    bunTest.expect(JSON.stringify(record)).not.toContain('blocked');
  });

  bunTest.test('skips plain allows unless includeAllows is set', () => {
    recordDecision({ enabled: true, path: file }, allow('x'), event({ command: 'ls' }));
    bunTest.expect(existsSync(file)).toBe(false);

    recordDecision(
      { enabled: true, path: file, includeAllows: true },
      allow('x'),
      event({ command: 'ls' }),
    );
    bunTest.expect(lines()).toHaveLength(1);
  });

  bunTest.test('records warn and path subjects, never Write or Edit content', () => {
    recordDecision(
      { enabled: true, path: file },
      warn('hint', 'm'),
      event(
        { file_path: '/work/.env', content: 'API_TOKEN=abc123', new_string: 'secret' },
        'Write',
      ),
    );

    const [record] = lines();

    bunTest.expect(record?.['path']).toBe('/work/.env');
    bunTest.expect(JSON.stringify(record)).not.toContain('abc123');
    bunTest.expect(JSON.stringify(record)).not.toContain('secret');
  });

  bunTest.test('scrubs secrets and truncates to 400 characters', () => {
    const password = 'pw-fictional';
    const token = `ghp_${'a1B2c3D4e5'.repeat(4)}`;

    const command = `curl -H "Authorization: Bearer ${token}" https://u:${password}@x.invalid/a?k=1 API_KEY=sk-live-0123456789abcdef0123 ${'x '.repeat(300)}`;

    recordDecision({ enabled: true, path: file }, deny('r', 'm'), event({ command }));

    const logged = String(lines()[0]?.['command']);

    bunTest.expect(logged).not.toContain(token);
    bunTest.expect(logged).not.toContain(password);
    bunTest.expect(logged).not.toContain('sk-live-0123456789abcdef0123');
    bunTest.expect(logged).toContain('[REDACTED]');
    bunTest.expect(logged.length).toBeLessThanOrEqual(403);
  });

  bunTest.test('rotates at 5 MiB and keeps one .1 file', () => {
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, 'x'.repeat(MAX_LOG_BYTES));
    recordDecision({ enabled: true, path: file }, deny('r', 'm'), event({ command: 'one' }));
    bunTest.expect(statSync(`${file}.1`).size).toBe(MAX_LOG_BYTES);
    bunTest.expect(lines()).toHaveLength(1);

    writeFileSync(file, 'y'.repeat(MAX_LOG_BYTES));
    recordDecision({ enabled: true, path: file }, deny('r', 'm'), event({ command: 'two' }));
    bunTest.expect(readFileSync(`${file}.1`, 'utf8').startsWith('y')).toBe(true);
  });

  bunTest.test('respects enabled false and TRIPWIRE_LOG=0', () => {
    recordDecision({ enabled: false, path: file }, deny('r', 'm'), event({ command: 'a' }));
    bunTest.expect(existsSync(file)).toBe(false);

    process.env['TRIPWIRE_LOG'] = '0';

    try {
      recordDecision({ enabled: true, path: file }, deny('r', 'm'), event({ command: 'a' }));
      bunTest.expect(existsSync(file)).toBe(false);
    } finally {
      Reflect.deleteProperty(process.env, 'TRIPWIRE_LOG');
    }
  });

  bunTest.test('swallows write errors', () => {
    const blocker = path.join(root, 'blocker');

    writeFileSync(blocker, '');
    bunTest
      .expect(() => {
        recordDecision(
          { enabled: true, path: path.join(blocker, 'sub', 'log.jsonl') },
          deny('r', 'm'),
          event({ command: 'a' }),
        );
      })
      .not.toThrow();
  });

  bunTest.test('defaults to XDG_STATE_HOME', () => {
    process.env['XDG_STATE_HOME'] = root;

    try {
      recordDecision(undefined, deny('r', 'm'), event({ command: 'a' }));
      bunTest.expect(lines(path.join(root, 'tripwire', 'decisions.jsonl'))).toHaveLength(1);
    } finally {
      Reflect.deleteProperty(process.env, 'XDG_STATE_HOME');
    }
  });

  bunTest.test('buildRecord handles missing session and cwd', () => {
    const record = buildRecord(deny('r', 'm'), {
      host: 'cursor',
      tool: 'Read',
      toolInput: undefined,
      cwd: null,
      sessionId: undefined,
    });

    bunTest.expect(record.cwd).toBeNull();
    bunTest.expect(record.session_id).toBeNull();
  });
});

bunTest.describe('log config', () => {
  bunTest.test('defaults to enabled', () => {
    bunTest.expect(getDefaultConfig().log).toEqual({ enabled: true, includeAllows: false });
  });

  bunTest.test(
    'accepts the strict schema and rejects unknown keys and relative paths',
    async () => {
      const valid = await load({ enabled: false, path: '/x/y.jsonl', includeAllows: true });
      const extra = await load({ enabled: true, extra: 1 });
      const relative = await load({ enabled: true, path: 'rel.jsonl' });
      const missing = await load({ path: '/x' });

      bunTest.expect(valid.ok).toBe(true);
      bunTest.expect(extra.ok).toBe(false);
      bunTest.expect(relative.ok).toBe(false);
      bunTest.expect(missing.ok).toBe(false);
    },
  );
});

bunTest.describe('tripwire stats', () => {
  bunTest.test('parses windows', () => {
    bunTest.expect(parseSince('24h')).toBe(86_400_000);
    bunTest.expect(parseSince('30m')).toBe(1_800_000);
    bunTest.expect(parseSince('soon')).toBeNull();
  });

  bunTest.test('summarises counts by decision and rule with top five examples', () => {
    const now = Date.now();
    const old = new Date(now - 3 * 86_400_000).toISOString();
    const recent = new Date(now - 1000).toISOString();

    const rows = [
      ...Array.from({ length: 7 }, (_, index) => ({
        ts: recent,
        decision: 'deny',
        rule: 'r1',
        command: `cmd-${index}`,
      })),
      { ts: recent, decision: 'deny', rule: 'r1', command: 'cmd-0' },
      { ts: recent, decision: 'ask', rule: 'r2', path: '/p' },
      { ts: old, decision: 'deny', rule: 'r1', command: 'old' },
    ].map((row) => JSON.stringify(row));

    const records = parseRecords([...rows, 'torn{', ''], now - 86_400_000);
    const summary = summarise(records, 'f', '24h');

    bunTest.expect(summary.total).toBe(9);
    bunTest.expect(summary.byDecision).toEqual({ deny: 8, ask: 1 });
    bunTest.expect(summary.rules[0]?.rule).toBe('r1');
    bunTest.expect(summary.rules[0]?.examples).toHaveLength(5);
    bunTest.expect(summary.rules[0]?.examples[0]).toEqual({ text: 'cmd-0', count: 2 });
  });

  bunTest.test('CLI prints JSON from a file', () => {
    const log = path.join(root, 'in.jsonl');

    writeFileSync(
      log,
      `${JSON.stringify({ ts: new Date().toISOString(), decision: 'deny', rule: 'r', command: 'c' })}\n`,
    );

    const child = Bun.spawnSync(
      [process.execPath, entry, 'stats', '--file', log, '--since', '1h', '--json'],
      { env: { HOME: root, PATH: path.dirname(process.execPath) }, stdout: 'pipe', stderr: 'pipe' },
    );

    bunTest.expect(child.exitCode).toBe(0);
    bunTest.expect(JSON.parse(child.stdout.toString())).toMatchObject({ total: 1 });
  });
});

bunTest.describe('hook integration', () => {
  bunTest.test('the hook logs a deny; allows and TRIPWIRE_LOG=0 write nothing', () => {
    const home = path.join(root, 'home');

    mkdirSync(home);

    hook(home, {}, 'printf ok');
    bunTest
      .expect(existsSync(path.join(home, '.local/state/tripwire/decisions.jsonl')))
      .toBe(false);

    hook(home, { TRIPWIRE_LOG: '0' }, 'rm -rf /');
    bunTest
      .expect(existsSync(path.join(home, '.local/state/tripwire/decisions.jsonl')))
      .toBe(false);

    hook(home, {}, 'rm -rf /');

    const [record] = lines(path.join(home, '.local/state/tripwire/decisions.jsonl'));

    bunTest.expect(record).toMatchObject({ decision: 'deny', tool: 'Bash', command: 'rm -rf /' });
  });

  bunTest.test('tripwire test never writes the log', () => {
    const home = path.join(root, 'home2');

    mkdirSync(home);
    Bun.spawnSync([process.execPath, entry, 'test', 'rm -rf /'], {
      env: { HOME: home, PATH: path.dirname(process.execPath) },
      stdout: 'pipe',
      stderr: 'pipe',
    });
    bunTest
      .expect(existsSync(path.join(home, '.local/state/tripwire/decisions.jsonl')))
      .toBe(false);
  });
});
