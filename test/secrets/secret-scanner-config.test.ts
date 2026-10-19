import * as bunTest from 'bun:test';
import { mkdtemp, rm, stat, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Effect } from 'effect';

import { loadConfigResult } from '../../src/lib/config';
import { scanAndRedact, type ScannerRunner } from '../../src/lib/secrets';

let dir = '';

bunTest.beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'tripwire-scanner-config-'));
});

bunTest.afterEach(async () => {
  await rm(dir, { force: true, recursive: true });
});

const load = async (secretScanner: unknown) => {
  const file = path.join(dir, 'config.json');
  await writeFile(file, JSON.stringify({ secretScanner }));

  return Effect.runPromise(loadConfigResult(file));
};

const base = { executable: 'betterleaks', timeoutMs: 5000 } as const;

bunTest.describe('secretScanner config keys', () => {
  bunTest.test('accepts an absolute configPath', async () => {
    const result = await load({ ...base, configPath: '/synthetic/betterleaks.toml' });
    bunTest.expect(result.ok).toBe(true);
  });

  bunTest.test('accepts inline allowlists', async () => {
    const result = await load({
      ...base,
      allowlists: [
        {
          description: 'synthetic',
          rules: ['generic-api-key'],
          target: 'line',
          regexes: ['^synthetic$'],
        },
      ],
    });

    bunTest.expect(result.ok).toBe(true);

    if (result.ok) {
      bunTest
        .expect(result.config.secretScanner.allowlists?.[0]?.rules)
        .toEqual(['generic-api-key']);
    }
  });

  bunTest.test('rejects a relative configPath', async () => {
    const result = await load({ ...base, configPath: 'betterleaks.toml' });
    bunTest.expect(result.ok).toBe(false);
  });

  bunTest.test('rejects configPath combined with allowlists', async () => {
    const result = await load({
      ...base,
      configPath: '/synthetic/betterleaks.toml',
      allowlists: [{ description: 'x', rules: ['jwt'], regexes: ['^x$'] }],
    });

    bunTest.expect(result.ok).toBe(false);
  });

  bunTest.test('rejects unknown allowlist keys, bad targets, and empty lists', async () => {
    const entry = { description: 'x', rules: ['jwt'], regexes: ['^x$'] };

    for (const bad of [
      { ...entry, extra: true },
      { ...entry, target: 'path' },
      { ...entry, rules: [] },
      { ...entry, regexes: [] },
    ]) {
      const result = await load({ ...base, allowlists: [bad] });
      bunTest.expect(result.ok).toBe(false);
    }
  });
});

const recordingRunner =
  (calls: string[]): ScannerRunner =>
  (invocation) => {
    calls.push(invocation.args.at(-1) ?? '');

    return { status: 0, stdout: '[]' };
  };

bunTest.describe('generated Betterleaks config file', () => {
  bunTest.test('is written once per process, private, and extends the default rules', async () => {
    const calls: string[] = [];
    const config = { ...base, executable: '/synthetic/betterleaks' };

    scanAndRedact('SYNTHETIC_ONE', config, recordingRunner(calls));
    scanAndRedact('SYNTHETIC_TWO', config, recordingRunner(calls));

    bunTest.expect(calls).toHaveLength(2);
    bunTest.expect(calls[0]).toBe(calls[1]);

    const file = calls[0] ?? '';
    const info = await stat(file);
    bunTest.expect(info.mode & 0o777).toBe(0o600);
    bunTest.expect(await readFile(file, 'utf8')).toContain('useDefault = true');
  });

  bunTest.test('inline allowlists produce a separate config', async () => {
    const calls: string[] = [];

    scanAndRedact('SYNTHETIC_ONE', base, recordingRunner(calls));
    scanAndRedact(
      'SYNTHETIC_TWO',
      {
        ...base,
        allowlists: [{ description: 'inline', rules: ['jwt'], regexes: ['^inline-synthetic$'] }],
      },
      recordingRunner(calls),
    );

    bunTest.expect(calls[0]).not.toBe(calls[1]);
    bunTest.expect(await readFile(calls[1] ?? '', 'utf8')).toContain('inline-synthetic');
  });
});
