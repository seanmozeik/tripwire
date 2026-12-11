// Append-only JSON Lines log of hook decisions that are not a plain allow.
// Best effort: one bounded synchronous append, every error swallowed. Only the
// hook path writes it; `tripwire test` and the library `decide` never do.

import { appendFileSync, mkdirSync, renameSync, rmdirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import type { LogConfig } from './config';
import type { Decision } from './decision';
import { decisionLogEnvironment } from './environment';

const MAX_FIELD_CHARS = 400;
const MAX_LOG_BYTES = 5 * 1024 * 1024;

interface DecisionLogEvent {
  readonly host: string;
  readonly tool: string;
  readonly toolInput: unknown;
  readonly cwd: string | null;
  readonly sessionId: string | undefined;
}

interface DecisionRecord {
  readonly ts: string;
  readonly host: string;
  readonly tool: string;
  readonly decision: string;
  readonly rule: string;
  readonly command?: string;
  readonly path?: string;
  readonly cwd: string | null;
  readonly session_id: string | null;
}

const REDACTED = '[REDACTED]';

// Cheap, deterministic scrub. The Betterleaks process is too slow for the hook
// path, so this covers the common credential shapes in a command line.
const SECRET_PATTERNS: readonly (readonly [RegExp, string])[] = [
  [
    /(?<head>authorization\s*[:=]\s*)(?:bearer\s+|basic\s+|token\s+)?[^\s'"]+/giu,
    `$<head>${REDACTED}`,
  ],
  [/\b(?<head>bearer\s+)[A-Za-z0-9._~+/=-]{8,}/giu, `$<head>${REDACTED}`],
  [
    /(?<head>--?(?:password|passwd|token|secret|api-?key|auth|access-?key|client-?secret)(?:=|\s+))[^\s'"]+/giu,
    `$<head>${REDACTED}`,
  ],
  [
    /\b(?<head>[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Za-z0-9_]*=)(?:"[^"]*"|'[^']*'|\S+)/giu,
    `$<head>${REDACTED}`,
  ],
  [/(?<head>:\/\/[^\s:/@]+:)[^\s@/]+@/gu, `$<head>${REDACTED}@`],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/gu, REDACTED],
  [
    /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{20,})/gu,
    REDACTED,
  ],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/gu, REDACTED],
  [/\b(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{40,}\b/gu, REDACTED],
];

const scrubSecrets = (text: string): string => {
  let out = text;

  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }

  return out;
};

const clip = (text: string, limit = MAX_FIELD_CHARS): string =>
  text.length > limit ? `${text.slice(0, limit)}...` : text;

const scrubbed = (text: string): string => clip(scrubSecrets(text));

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const firstString = (record: Record<string, unknown>, names: readonly string[]): string | null => {
  for (const name of names) {
    const value = record[name];

    if (typeof value === 'string' && value.length > 0) {
      return value;
    }

    if (Array.isArray(value) && value.every((part): part is string => typeof part === 'string')) {
      return value.join(' ');
    }
  }

  return null;
};

// Write, Edit, and other content-carrying fields are never read. Only the
// command line or the target path is recorded.
const subject = (toolInput: unknown): { command?: string; path?: string } => {
  if (!isRecord(toolInput)) {
    return {};
  }

  const command = firstString(toolInput, ['command', 'cmd']);

  if (command !== null) {
    return { command: scrubbed(command) };
  }

  const target = firstString(toolInput, ['file_path', 'path', 'notebook_path']);

  return target === null ? {} : { path: scrubbed(target) };
};

const buildRecord = (
  decision: Decision,
  event: DecisionLogEvent,
  now: Date = new Date(),
): DecisionRecord => ({
  ts: now.toISOString(),
  host: event.host,
  tool: clip(event.tool, 80),
  decision: decision.kind,
  rule: clip(decision.rule, 120),
  ...subject(event.toolInput),
  cwd: event.cwd === null ? null : scrubbed(event.cwd),
  session_id: event.sessionId === undefined ? null : clip(event.sessionId, 120),
});

const defaultLogPath = (): string => {
  const { stateHome } = decisionLogEnvironment();

  const base =
    stateHome !== undefined && path.isAbsolute(stateHome)
      ? stateHome
      : path.join(homedir(), '.local/state');

  return path.join(base, 'tripwire', 'decisions.jsonl');
};

const resolveLogPath = (config: LogConfig | undefined): string => config?.path ?? defaultLogPath();

const ROTATE_LOCK_STALE_MS = 10_000;

const tryAcquireRotateLock = (lockDir: string): boolean => {
  try {
    mkdirSync(lockDir, { mode: 0o700 });

    return true;
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) {
      return false;
    }
  }

  try {
    if (Date.now() - statSync(lockDir).mtimeMs > ROTATE_LOCK_STALE_MS) {
      rmdirSync(lockDir);
      mkdirSync(lockDir, { mode: 0o700 });

      return true;
    }
  } catch {
    // Another process reclaimed or still owns the lock.
  }

  return false;
};

const releaseRotateLock = (lockDir: string): void => {
  try {
    rmdirSync(lockDir);
  } catch {
    // Best-effort cleanup.
  }
};

const rotateIfLarge = (file: string): void => {
  const lockDir = `${file}.rotate.lock`;

  if (!tryAcquireRotateLock(lockDir)) {
    return;
  }

  try {
    if (statSync(file).size >= MAX_LOG_BYTES) {
      renameSync(file, `${file}.1`);
    }
  } catch {
    // Missing file or a rotation race: the append below still works.
  } finally {
    releaseRotateLock(lockDir);
  }
};

const appendLine = (file: string, line: string): void => {
  try {
    appendFileSync(file, line, { flag: 'a', mode: 0o600 });
  } catch (error) {
    if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT')) {
      return;
    }

    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    appendFileSync(file, line, { flag: 'a', mode: 0o600 });
  }
};

const recordDecision = (
  config: LogConfig | undefined,
  decision: Decision,
  event: DecisionLogEvent,
): void => {
  try {
    if (decisionLogEnvironment().disabled || config?.enabled === false) {
      return;
    }

    if (decision.kind === 'allow' && config?.includeAllows !== true) {
      return;
    }

    const file = resolveLogPath(config);

    rotateIfLarge(file);
    appendLine(file, `${JSON.stringify(buildRecord(decision, event))}\n`);
  } catch {
    // Logging never blocks or breaks the hook.
  }
};

export {
  MAX_LOG_BYTES,
  buildRecord,
  defaultLogPath,
  recordDecision,
  resolveLogPath,
  scrubSecrets,
  type DecisionLogEvent,
  type DecisionRecord,
};
