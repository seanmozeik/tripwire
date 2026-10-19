// Betterleaks supplies the maintained secret-rule set. The stdin command keeps
// scanned content in memory and writes its JSON report to stdout.

import { spawnSync } from 'node:child_process';
import { mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { Result, Schema } from 'effect';

import type { SecretScannerConfig } from './config';
import { renderBetterleaksConfig } from './secret-allowlist';
import { dropBenignFindings } from './secret-finding-filter';
import {
  authorizationSegments,
  encodedAwarePattern,
  escapeRegExp,
  urlDecodedCopies,
} from './secret-scan-inputs';

export { escapeRegExp } from './secret-scan-inputs';

const BetterleaksFindingSchema = Schema.Struct({
  RuleID: Schema.String,
  Description: Schema.String,
  StartLine: Schema.Finite,
  EndLine: Schema.Finite,
  Secret: Schema.String,
  Match: Schema.String,
});

const BetterleaksReportSchema = Schema.Array(BetterleaksFindingSchema);

type BetterleaksFinding = typeof BetterleaksFindingSchema.Type;

interface ScanSuccess {
  readonly ok: true;
  readonly hits: readonly { readonly rule: string; readonly count: number }[];
  readonly redacted: string;
  // Set only when the output was too large to scan whole. The middle of the
  // output was not read.
  readonly unscannedBytes?: number;
}

// Output above this size is scanned in part. Betterleaks on multi-megabyte
// output regularly exceeds the process timeout, which blocked the tool result
// anyway. The scan reads the first HEAD bytes and the last TAIL bytes.
const MAX_SCAN_BYTES = 4 * 1024 * 1024;
const HEAD_SCAN_BYTES = 3 * 1024 * 1024;
const TAIL_SCAN_BYTES = 1024 * 1024;

// Output above this size is not scanned at all.
const MAX_PARTIAL_SCAN_BYTES = 32 * 1024 * 1024;

interface ScanSkipped {
  readonly ok: true;
  readonly skipped: true;
  readonly bytes: number;
  readonly limitBytes: number;
}

type ScanFailureCategory =
  | 'missing-executable'
  | 'timeout'
  | 'non-zero-exit'
  | 'malformed-json'
  | 'config-unavailable';

interface ScanFailure {
  readonly ok: false;
  readonly category: ScanFailureCategory;
}

type ScanResult = ScanSuccess | ScanSkipped | ScanFailure;

interface ScannerInvocation {
  readonly executable: string;
  readonly args: readonly string[];
  readonly input: string;
  readonly timeoutMs: number;
}

interface ScannerProcessResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly error?: unknown;
}

type ScannerRunner = (invocation: ScannerInvocation) => ScannerProcessResult;

const BETTERLEAKS_ARGS = [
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
] as const;

const defaultScannerRunner: ScannerRunner = ({ executable, args, input, timeoutMs }) => {
  const result = spawnSync(executable, args, {
    encoding: 'utf8',
    input,
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['pipe', 'pipe', 'ignore'],
    timeout: timeoutMs,
  });

  const processResult: ScannerProcessResult = {
    status: result.status,
    stdout: typeof result.stdout === 'string' ? result.stdout : '',
  };

  return result.error === undefined ? processResult : { ...processResult, error: result.error };
};

const errorCode = (cause: unknown): string | undefined => {
  if (typeof cause !== 'object' || cause === null || !('code' in cause)) {
    return undefined;
  }

  return typeof cause.code === 'string' ? cause.code : undefined;
};

const classifyExecutionFailure = (cause: unknown): ScanFailureCategory => {
  const code = errorCode(cause);

  if (code === 'ENOENT') {
    return 'missing-executable';
  }

  if (code === 'ETIMEDOUT') {
    return 'timeout';
  }

  return 'non-zero-exit';
};

const summarizeHits = (
  findings: readonly BetterleaksFinding[],
): readonly { rule: string; count: number }[] => {
  const counts = new Map<string, number>();

  for (const finding of findings) {
    counts.set(finding.RuleID, (counts.get(finding.RuleID) ?? 0) + 1);
  }

  return [...counts.entries()].map(([rule, count]) => ({ rule, count }));
};

// Replace every found secret in the original input with a tagged redaction in
// one pass. Findings are deduplicated by (Secret, RuleID) and one alternation
// matches the longest secret first, so a tag can never be matched again. A
// secret that was found in a URL-decoded copy and is absent from the original
// is redacted through a pattern that also matches its percent-encoded form.
const redactWith = (input: string, findings: readonly BetterleaksFinding[]): string => {
  const ruleBySecret = new Map<string, string>();

  for (const finding of findings) {
    if (finding.Secret !== '' && !ruleBySecret.has(finding.Secret)) {
      ruleBySecret.set(finding.Secret, finding.RuleID);
    }
  }

  if (ruleBySecret.size === 0) {
    return input;
  }

  const secrets = [...ruleBySecret.keys()].toSorted((a, b) => b.length - a.length);
  const pattern = new RegExp(secrets.map((secret) => escapeRegExp(secret)).join('|'), 'gu');

  let output = input.replaceAll(
    pattern,
    (matched) => `[REDACTED:${ruleBySecret.get(matched) ?? 'secret'}]`,
  );

  for (const secret of secrets) {
    if (!input.includes(secret)) {
      output = output.replaceAll(
        new RegExp(encodedAwarePattern(secret), 'gu'),
        `[REDACTED:${ruleBySecret.get(secret) ?? 'secret'}]`,
      );
    }
  }

  return output;
};

// The generated config is written once per process into a private directory.
// The atomic rename means Betterleaks never reads a partial file.
const generatedConfigs = new Map<string, string>();
const generatedDirs: string[] = [];
let cleanupRegistered = false;

const removeGeneratedDirs = (): void => {
  for (const dir of generatedDirs.splice(0)) {
    try {
      rmSync(dir, { force: true, recursive: true });
    } catch {
      // Best-effort cleanup of a temporary directory.
    }
  }
};

const generatedConfigPath = (config: SecretScannerConfig): string => {
  const content = renderBetterleaksConfig(config.allowlists ?? []);
  const cached = generatedConfigs.get(content);

  if (cached !== undefined) {
    return cached;
  }

  const dir = mkdtempSync(path.join(tmpdir(), 'tripwire-betterleaks-'));
  generatedDirs.push(dir);

  if (!cleanupRegistered) {
    cleanupRegistered = true;
    process.once('exit', removeGeneratedDirs);
  }

  const partial = path.join(dir, 'betterleaks.toml.partial');
  const final = path.join(dir, 'betterleaks.toml');
  writeFileSync(partial, content, { mode: 0o600 });
  renameSync(partial, final);
  generatedConfigs.set(content, final);

  return final;
};

const scannerConfigPath = (config: SecretScannerConfig): string =>
  config.configPath ?? generatedConfigPath(config);

type RunOutcome =
  | { readonly ok: true; readonly findings: readonly BetterleaksFinding[] }
  | ScanFailure;

const runScanner = (
  text: string,
  config: SecretScannerConfig,
  configPath: string,
  runner: ScannerRunner,
): RunOutcome => {
  let processResult: ScannerProcessResult;

  try {
    processResult = runner({
      executable: config.executable,
      args: [...BETTERLEAKS_ARGS, '--config', configPath],
      input: text,
      timeoutMs: config.timeoutMs,
    });
  } catch {
    return { ok: false, category: 'non-zero-exit' };
  }

  if (processResult.error !== undefined) {
    return { ok: false, category: classifyExecutionFailure(processResult.error) };
  }

  if (processResult.status !== 0) {
    return { ok: false, category: 'non-zero-exit' };
  }

  let parsed: unknown;

  try {
    parsed = JSON.parse(processResult.stdout) as unknown;
  } catch {
    return { ok: false, category: 'malformed-json' };
  }

  const decoded = Schema.decodeUnknownResult(BetterleaksReportSchema)(parsed);

  return Result.isFailure(decoded)
    ? { ok: false, category: 'malformed-json' }
    : { ok: true, findings: dropBenignFindings(decoded.success, text) };
};

// The first HEAD and the last TAIL bytes, joined by a newline. Cut points can
// split a multi-byte character; the scan text only needs to be readable.
const headAndTail = (input: string): string => {
  const buffer = Buffer.from(input, 'utf8');

  return [
    buffer.subarray(0, HEAD_SCAN_BYTES).toString('utf8'),
    buffer.subarray(buffer.length - TAIL_SCAN_BYTES).toString('utf8'),
  ].join('\n');
};

const findingKey = (finding: BetterleaksFinding): string =>
  `${finding.RuleID}\u0000${finding.Secret}`;

const scanAndRedact = (
  input: string,
  config: SecretScannerConfig,
  runner: ScannerRunner = defaultScannerRunner,
): ScanResult => {
  if (input.length === 0) {
    return { ok: true, hits: [], redacted: input };
  }

  const bytes = Buffer.byteLength(input, 'utf8');

  if (bytes > MAX_PARTIAL_SCAN_BYTES) {
    return { ok: true, skipped: true, bytes, limitBytes: MAX_PARTIAL_SCAN_BYTES };
  }

  let configPath: string;

  try {
    configPath = scannerConfigPath(config);
  } catch {
    return { ok: false, category: 'config-unavailable' };
  }

  const partial = bytes > MAX_SCAN_BYTES;
  const scanned = partial ? headAndTail(input) : input;
  const base = runScanner(scanned, config, configPath, runner);

  if (!base.ok) {
    return base;
  }

  const findings = [...base.findings];
  const seen = new Set(findings.map((finding) => findingKey(finding)));

  // Extra reads of the same text. A finding already seen is not counted twice.
  const extras = [authorizationSegments(scanned), ...urlDecodedCopies(scanned)].filter(
    (extra): extra is string => extra !== null,
  );

  for (const extra of extras) {
    const outcome = runScanner(extra, config, configPath, runner);

    if (!outcome.ok) {
      return outcome;
    }

    for (const finding of outcome.findings) {
      if (!seen.has(findingKey(finding))) {
        seen.add(findingKey(finding));
        findings.push(finding);
      }
    }
  }

  return {
    ok: true,
    hits: summarizeHits(findings),
    redacted: redactWith(input, findings),
    ...(partial && { unscannedBytes: bytes - HEAD_SCAN_BYTES - TAIL_SCAN_BYTES }),
  };
};

// `escapeRegExp` is exported so tests and callers can build patterns over the
// Redacted output without reimplementing escaping.
export type {
  BetterleaksFinding,
  ScanFailure,
  ScanSkipped,
  ScanFailureCategory,
  ScannerInvocation,
  ScannerProcessResult,
  ScannerRunner,
  ScanResult,
  ScanSuccess,
};

export { HEAD_SCAN_BYTES, MAX_PARTIAL_SCAN_BYTES, MAX_SCAN_BYTES, TAIL_SCAN_BYTES, scanAndRedact };
