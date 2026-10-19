import * as bunTest from 'bun:test';

import {
  MAX_PARTIAL_SCAN_BYTES,
  MAX_SCAN_BYTES,
  scanAndRedact,
  type ScannerRunner,
} from '../src/lib/secrets';
import { postSecretScrub } from '../src/rules/post-secret-scrub';

const scannerConfig = { executable: '/custom/bin/betterleaks', timeoutMs: 1250 } as const;

const finding = (rule: string, secret: string) => ({
  RuleID: rule,
  Description: 'Synthetic test rule',
  StartLine: 1,
  EndLine: 1,
  Secret: secret,
  Match: secret,
});

const reportRunner =
  (report: unknown): ScannerRunner =>
  () => ({ status: 0, stdout: JSON.stringify(report) });

bunTest.describe('scanAndRedact', () => {
  bunTest.test('uses stdin mode and passes the configured executable and timeout', () => {
    const fixture = 'SYNTHETIC_SCANNER_INPUT';
    let invocation: Parameters<ScannerRunner>[0] | undefined;

    const runner: ScannerRunner = (value) => {
      invocation = value;

      return { status: 0, stdout: '[]' };
    };

    bunTest
      .expect(scanAndRedact(fixture, scannerConfig, runner))
      .toEqual({ ok: true, hits: [], redacted: fixture });

    const baseArgs = [
      'stdin',
      '--report-format',
      'json',
      '--report-path',
      '-',
      '--exit-code',
      '0',
      '--no-banner',
      '--no-color',
      '--log-level',
      'error',
    ];

    bunTest.expect(invocation?.executable).toBe(scannerConfig.executable);
    bunTest.expect(invocation?.input).toBe(fixture);
    bunTest.expect(invocation?.timeoutMs).toBe(scannerConfig.timeoutMs);
    bunTest.expect(invocation?.args.slice(0, baseArgs.length)).toEqual(baseArgs);
    bunTest.expect(invocation?.args[baseArgs.length]).toBe('--config');
    bunTest.expect(invocation?.args[baseArgs.length + 1]).toMatch(/betterleaks\.toml$/u);
    bunTest.expect(invocation?.args).toHaveLength(baseArgs.length + 2);
  });

  bunTest.test('preserves exact redaction behavior for overlapping findings', () => {
    const short = 'SYNTHETIC_SECRET';
    const long = 'SYNTHETIC_SECRET_LONG';
    const input = `${long} / ${short} / ${long}`;

    const result = scanAndRedact(
      input,
      scannerConfig,
      reportRunner([finding('short-rule', short), finding('long-rule', long)]),
    );

    bunTest.expect(result).toEqual({
      ok: true,
      hits: [
        { rule: 'short-rule', count: 1 },
        { rule: 'long-rule', count: 1 },
      ],
      redacted: '[REDACTED:long-rule] / [REDACTED:short-rule] / [REDACTED:long-rule]',
    });
  });

  bunTest.test('redacts repeated identical secrets once without nesting tags', () => {
    const secret = 'synthetic-repeat-secret';
    const input = `${secret} = ${secret}\n${secret} = ${secret}\n${secret} = ${secret}`;

    const result = scanAndRedact(
      input,
      scannerConfig,
      reportRunner([
        finding('generic-test', secret),
        finding('generic-test', secret),
        finding('generic-test', secret),
      ]),
    );

    const line = '[REDACTED:generic-test] = [REDACTED:generic-test]';
    bunTest.expect(result).toMatchObject({ ok: true, redacted: `${line}\n${line}\n${line}` });
    bunTest.expect(result.ok && 'redacted' in result ? result.redacted : '').not.toContain('[[');
  });

  bunTest.test('never re-matches text inside a redaction tag', () => {
    const inner = 'generic';
    const outer = 'synthetic-pass-value';

    const result = scanAndRedact(
      `${outer} ${inner}`,
      scannerConfig,
      reportRunner([finding('generic-test', outer), finding('other', inner)]),
    );

    bunTest
      .expect(result)
      .toMatchObject({ ok: true, redacted: '[REDACTED:generic-test] [REDACTED:other]' });
  });

  bunTest.test('skips output above the partial-scan cap without running the scanner', () => {
    let called = false;
    const input = 'x'.repeat(MAX_PARTIAL_SCAN_BYTES + 1);

    const result = scanAndRedact(input, scannerConfig, () => {
      called = true;

      return { status: 0, stdout: '[]' };
    });

    bunTest.expect(called).toBe(false);
    bunTest
      .expect(result)
      .toEqual({
        ok: true,
        skipped: true,
        bytes: MAX_PARTIAL_SCAN_BYTES + 1,
        limitBytes: MAX_PARTIAL_SCAN_BYTES,
      });
  });

  bunTest.test('scans the head and the tail of output above the size cap', () => {
    const inputs: string[] = [];
    const head = `HEAD${'a'.repeat(100)}`;
    const tail = `${'b'.repeat(100)}TAIL`;
    const input = `${head}${'x'.repeat(MAX_SCAN_BYTES)}${tail}`;

    const result = scanAndRedact(input, scannerConfig, (invocation) => {
      inputs.push(invocation.input);

      return { status: 0, stdout: '[]' };
    });

    bunTest.expect(inputs).toHaveLength(1);
    bunTest
      .expect(Buffer.byteLength(inputs[0] ?? '', 'utf8'))
      .toBeLessThanOrEqual(MAX_SCAN_BYTES + 1);
    bunTest.expect(inputs[0]).toContain(head);
    bunTest.expect(inputs[0]).toContain(tail);
    bunTest.expect(result).toMatchObject({ ok: true });
    bunTest.expect(result).toHaveProperty('unscannedBytes');
  });

  bunTest.test('scans output at exactly the size cap', () => {
    let called = false;
    const input = 'x'.repeat(MAX_SCAN_BYTES);

    scanAndRedact(input, scannerConfig, () => {
      called = true;

      return { status: 0, stdout: '[]' };
    });

    bunTest.expect(called).toBe(true);
  });

  bunTest.test('passes a configured Betterleaks config path through unchanged', () => {
    let invocation: Parameters<ScannerRunner>[0] | undefined;

    scanAndRedact(
      'SYNTHETIC_CONFIG_PATH_INPUT',
      { ...scannerConfig, configPath: '/synthetic/own.toml' },
      (value) => {
        invocation = value;

        return { status: 0, stdout: '[]' };
      },
    );

    bunTest.expect(invocation?.args.slice(-2)).toEqual(['--config', '/synthetic/own.toml']);
  });

  bunTest.test('returns an exact no-hit result', () => {
    const fixture = 'SYNTHETIC_NO_HIT_INPUT';
    bunTest
      .expect(scanAndRedact(fixture, scannerConfig, reportRunner([])))
      .toEqual({ ok: true, hits: [], redacted: fixture });
  });

  bunTest.test('classifies a missing executable without exposing process details', () => {
    const fixture = 'SYNTHETIC_MISSING_EXECUTABLE_INPUT';
    const error = Object.assign(new Error(`do not expose ${fixture}`), { code: 'ENOENT' });

    const result = scanAndRedact(fixture, scannerConfig, () => ({
      status: null,
      stdout: fixture,
      error,
    }));

    bunTest.expect(result).toEqual({ ok: false, category: 'missing-executable' });
    bunTest.expect(JSON.stringify(result)).not.toContain(fixture);
  });

  bunTest.test('classifies a timeout without exposing process details', () => {
    const fixture = 'SYNTHETIC_TIMEOUT_INPUT';
    const error = Object.assign(new Error(`do not expose ${fixture}`), { code: 'ETIMEDOUT' });

    const result = scanAndRedact(fixture, scannerConfig, () => ({
      status: null,
      stdout: fixture,
      error,
    }));

    bunTest.expect(result).toEqual({ ok: false, category: 'timeout' });
    bunTest.expect(JSON.stringify(result)).not.toContain(fixture);
  });

  bunTest.test('classifies a non-zero exit without exposing scanner output', () => {
    const fixture = 'SYNTHETIC_NON_ZERO_INPUT';
    const result = scanAndRedact(fixture, scannerConfig, () => ({ status: 2, stdout: fixture }));

    bunTest.expect(result).toEqual({ ok: false, category: 'non-zero-exit' });
    bunTest.expect(JSON.stringify(result)).not.toContain(fixture);
  });

  bunTest.test('classifies invalid JSON without exposing scanner output', () => {
    const fixture = 'SYNTHETIC_INVALID_JSON_INPUT';

    const result = scanAndRedact(fixture, scannerConfig, () => ({
      status: 0,
      stdout: `{${fixture}`,
    }));

    bunTest.expect(result).toEqual({ ok: false, category: 'malformed-json' });
    bunTest.expect(JSON.stringify(result)).not.toContain(fixture);
  });

  bunTest.test('rejects every malformed finding instead of dropping it', () => {
    const result = scanAndRedact(
      'SYNTHETIC_MALFORMED_FINDING_INPUT',
      scannerConfig,
      reportRunner([finding('valid-rule', 'SYNTHETIC_VALUE'), { RuleID: 'incomplete' }]),
    );

    bunTest.expect(result).toEqual({ ok: false, category: 'malformed-json' });
  });
});

bunTest.describe('postSecretScrub', () => {
  bunTest.test('blocks scanner failure without exposing the source output', () => {
    const fixture = 'SYNTHETIC_POST_FAILURE_INPUT';

    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: fixture },
      secretScanner: scannerConfig,
      scannerRunner: () => ({ status: null, stdout: fixture, error: { code: 'ENOENT' } }),
    });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.rule).toBe('secret-scanner-failed');
    bunTest.expect(decision.message).toContain('Betterleaks 1.5.0');
    bunTest.expect(decision.message).not.toContain(fixture);
  });

  bunTest.test('blocks malformed scanner output without exposing the source output', () => {
    const fixture = 'SYNTHETIC_POST_MALFORMED_INPUT';

    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: fixture },
      secretScanner: scannerConfig,
      scannerRunner: () => ({ status: 0, stdout: `{${fixture}` }),
    });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.rule).toBe('secret-scanner-failed');
    bunTest.expect(decision.message).not.toContain(fixture);
  });

  bunTest.test('blocks a finding with only the exact redacted output', () => {
    const secret = 'SYNTHETIC_POST_SECRET';

    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: `value=${secret}` },
      secretScanner: scannerConfig,
      scannerRunner: reportRunner([finding('synthetic-rule', secret)]),
    });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.rule).toBe('secrets-in-output');
    bunTest.expect(decision.message).toContain('value=[REDACTED:synthetic-rule]');
    bunTest.expect(decision.message).not.toContain(secret);
  });

  bunTest.test('warns when output above the size cap was only partly scanned', () => {
    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: 'x'.repeat(MAX_SCAN_BYTES + 1) },
      secretScanner: scannerConfig,
      scannerRunner: () => ({ status: 0, stdout: '[]' }),
    });

    bunTest.expect(decision.kind).toBe('warn');
    bunTest.expect(decision.rule).toBe('secret-scanner-skipped');
    bunTest.expect(decision.message).toContain('3.0 MiB');
    bunTest.expect(decision.message).toContain('not scanned');
  });

  bunTest.test('warns instead of blocking when output is above the partial-scan cap', () => {
    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: 'x'.repeat(MAX_PARTIAL_SCAN_BYTES + 1) },
      secretScanner: scannerConfig,
      scannerRunner: () => {
        throw new Error('scanner must not run');
      },
    });

    bunTest.expect(decision.kind).toBe('warn');
    bunTest.expect(decision.rule).toBe('secret-scanner-skipped');
    bunTest.expect(decision.message).toContain('32.0 MiB');
  });

  bunTest.test('timeout message names secretScanner.timeoutMs and how to raise it', () => {
    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: 'SYNTHETIC_TIMEOUT_MESSAGE_INPUT' },
      secretScanner: scannerConfig,
      scannerRunner: () => ({ status: null, stdout: '', error: { code: 'ETIMEDOUT' } }),
    });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.message).toContain('Raise secretScanner.timeoutMs');
    bunTest.expect(decision.message).toContain('~/.config/tripwire/config.json');
  });

  bunTest.test('repeated findings give one redacted copy in the block reason', () => {
    const secret = 'synthetic-repeat-secret';

    const decision = postSecretScrub({
      toolName: 'Bash',
      response: { stdout: `${secret}\n${secret}\n${secret}` },
      secretScanner: scannerConfig,
      scannerRunner: reportRunner([
        finding('generic-test', secret),
        finding('generic-test', secret),
        finding('generic-test', secret),
      ]),
    });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.message).not.toContain('[[');
    bunTest.expect(decision.message.split('[REDACTED:generic-test]')).toHaveLength(4);
  });
});
