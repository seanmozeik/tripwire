import * as bunTest from 'bun:test';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { scanAndRedact } from '../../src/lib/secrets';

// Shared helpers for tests that run the real Betterleaks binary on synthetic
// text. Every high-entropy value is generated per run.

const betterleaks = Bun.which('betterleaks');
const scannerConfig = { executable: betterleaks ?? 'betterleaks', timeoutMs: 20_000 } as const;
const skip = betterleaks === null;

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const LOWER = 'abcdefghijklmnopqrstuvwxyz0123456789';
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

const entropy = (value: string): number => {
  const counts = new Map<string, number>();

  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  let total = 0;

  for (const count of counts.values()) {
    const p = count / value.length;
    total -= p * Math.log2(p);
  }

  return total;
};

// Redraw until the value has realistic entropy.
const randomChars = (length: number, alphabet: string = ALNUM): string => {
  const floor = Math.min(3.7, 0.93 * Math.log2(Math.min(alphabet.length, length)));

  for (;;) {
    const value = Array.from(randomBytes(length), (byte) => alphabet[byte % alphabet.length]).join(
      '',
    );

    if (entropy(value) >= floor) {
      return value;
    }
  }
};

const randomHex = (length: number): string => randomChars(length, '0123456789abcdef');

const entropicUuid = (): string => {
  for (;;) {
    const value = randomUUID();

    if (entropy(value.replaceAll('-', '')) >= 3.6) {
      return value;
    }
  }
};

const redact = (text: string): string => {
  const result = scanAndRedact(text, scannerConfig);

  if (!result.ok || 'skipped' in result) {
    throw new Error('scan failed in test');
  }

  return result.redacted;
};

const hits = (text: string): readonly string[] => {
  const result = scanAndRedact(text, scannerConfig);

  if (!result.ok || 'skipped' in result) {
    throw new Error('scan failed in test');
  }

  return result.hits.map((hit) => hit.rule);
};

const baselineDirectory = mkdtempSync(path.join(tmpdir(), 'tripwire-baseline-'));
const baselineConfig = path.join(baselineDirectory, 'baseline.toml');

await Bun.write(baselineConfig, '[extend]\nuseDefault = true\n');

// The module is shared by several test files, so the directory outlives any one
// file's afterAll hook and is removed when the process exits.
process.once('exit', () => {
  rmSync(baselineDirectory, { recursive: true, force: true });
});

// The stock Betterleaks rules, without Tripwire's allowlist.
const flaggedByStockRules = (text: string): boolean => {
  const result = scanAndRedact(text, { ...scannerConfig, configPath: baselineConfig });

  return result.ok && !('skipped' in result) && result.hits.length > 0;
};

// A control only tests the allowlist when the stock rules flag the draw.
const drawFlagged = (text: () => string): string => {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const candidate = text();

    if (flaggedByStockRules(candidate)) {
      return candidate;
    }
  }

  throw new Error('no draw was flagged by the stock rules');
};

// The allowlist must clear a draw that the stock rules flag.
const benignFlagged = (name: string, text: () => string): void => {
  bunTest.test.skipIf(skip)(`allows ${name}`, () => {
    bunTest.expect(hits(drawFlagged(text))).toEqual([]);
  });
};

// The value must not appear in the redacted output, and the scanner must report it.
const redactsSecret = (
  name: string,
  secret: () => string,
  build: (value: string) => string,
): void => {
  bunTest.test.skipIf(skip)(`redacts ${name}`, () => {
    let value = secret();

    for (let attempt = 0; !flaggedByStockRules(build(value)); attempt += 1) {
      if (attempt > 100) {
        throw new Error('no draw was flagged by the stock rules');
      }

      value = secret();
    }

    const out = redact(build(value));
    bunTest.expect(out).not.toContain(value);
  });
};

export {
  ALNUM,
  LETTERS,
  LOWER,
  benignFlagged,
  drawFlagged,
  entropicUuid,
  flaggedByStockRules,
  hits,
  randomChars,
  randomHex,
  redact,
  redactsSecret,
  scannerConfig,
  skip,
};
