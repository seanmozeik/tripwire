import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

// Advisory hints that repeat on every command. Each is emitted once per
// session. A deny is never throttled because only these names are listed.
const THROTTLED_HINT_RULES: ReadonlySet<string> = new Set([
  'consider-rg',
  'consider-fd',
  'consider-duf',
  'consider-procs',
  'consider-dust',
  'consider-bun-info',
  'rg-r-is-replace',
  'reviewed-module-unpinned',
]);

const HINT_TTL_MS = 6 * 60 * 60 * 1000;

const HINT_MAX_ENTRIES = 500;

interface HintThrottleOptions {
  readonly dir?: string;
  readonly now?: () => number;
  readonly ttlMs?: number;
  readonly maxEntries?: number;
}

interface HintScope {
  readonly sessionId?: string | undefined;
  readonly cwd?: string | null | undefined;
  readonly tool?: string | undefined;
}

type HintState = Record<string, number>;

const stateFileName = (): string => `tripwire-hints-${process.getuid?.() ?? 'user'}.json`;

const readRaw = (file: string): string => {
  try {
    return readFileSync(file, 'utf8');
  } catch (cause) {
    if (cause instanceof Error && 'code' in cause && cause.code === 'ENOENT') {
      return '{}';
    }

    throw cause;
  }
};

// A corrupt file reads as empty so the next write replaces it.
const parseState = (raw: string): unknown => {
  try {
    return JSON.parse(raw);
  } catch (cause) {
    if (cause instanceof SyntaxError) {
      return {};
    }

    throw cause;
  }
};

const readState = (file: string): HintState => {
  const parsed = parseState(readRaw(file));

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return {};
  }

  const state: HintState = {};

  for (const [key, value] of Object.entries(parsed)) {
    if (typeof value === 'number' && Number.isFinite(value)) {
      state[key] = value;
    }
  }

  return state;
};

const hintKey = (rule: string, scope: HintScope): string => {
  const session = scope.sessionId ?? `${scope.cwd ?? ''}\u0000${scope.tool ?? ''}`;

  return createHash('sha256').update(`${session}\u0000${rule}`).digest('hex').slice(0, 24);
};

const LOCK_STALE_MS = 5000;
const LOCK_RETRY_ATTEMPTS = 20;

const tryAcquireHintLock = (lockDir: string, now: number): boolean => {
  for (let attempt = 0; attempt < LOCK_RETRY_ATTEMPTS; attempt += 1) {
    try {
      mkdirSync(lockDir, { mode: 0o700 });

      return true;
    } catch (error) {
      if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST')) {
        return false;
      }
    }

    try {
      if (now - statSync(lockDir).mtimeMs > LOCK_STALE_MS) {
        rmdirSync(lockDir);
      }
    } catch {
      // Another process released or replaced the lock.
    }
  }

  return false;
};

const releaseHintLock = (lockDir: string): void => {
  try {
    rmdirSync(lockDir);
  } catch {
    // Best-effort cleanup.
  }
};

// True when the hint should be shown now. Records the emission. Fails open:
// any read or write problem lets the hint through.
const shouldEmitHint = (
  rule: string,
  scope: HintScope,
  options: HintThrottleOptions = {},
): boolean => {
  let lockDir: string | undefined;

  try {
    const now = (options.now ?? Date.now)();
    const ttlMs = options.ttlMs ?? HINT_TTL_MS;
    const maxEntries = options.maxEntries ?? HINT_MAX_ENTRIES;
    const dir = options.dir ?? tmpdir();
    const file = path.join(dir, stateFileName());
    const key = hintKey(rule, scope);

    mkdirSync(dir, { recursive: true });

    const candidateLock = `${file}.lock`;

    if (!tryAcquireHintLock(candidateLock, now)) {
      return true;
    }

    lockDir = candidateLock;

    const live = Object.entries(readState(file)).filter(([, at]) => now - at < ttlMs && at <= now);

    if (live.some(([existing]) => existing === key)) {
      return false;
    }

    live.push([key, now]);
    live.sort((a, b) => a[1] - b[1]);

    const kept = Object.fromEntries(live.slice(-maxEntries));
    const nonce = randomBytes(6).toString('hex');
    const temporary = `${file}.${process.pid}.${nonce}.tmp`;

    writeFileSync(temporary, JSON.stringify(kept), { mode: 0o600 });
    renameSync(temporary, file);

    return true;
  } catch (cause) {
    // Fail open: a filesystem problem must never hide or block a hint.
    if (cause instanceof Error) {
      return true;
    }

    throw cause;
  } finally {
    if (lockDir !== undefined) {
      releaseHintLock(lockDir);
    }
  }
};

export type { HintScope, HintThrottleOptions };

export { HINT_MAX_ENTRIES, HINT_TTL_MS, THROTTLED_HINT_RULES, shouldEmitHint, stateFileName };
