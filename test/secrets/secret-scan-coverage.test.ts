import * as bunTest from 'bun:test';

import { decide } from '../../src/dispatch';
import { MAX_SCAN_BYTES, scanAndRedact } from '../../src/lib/secrets';
import {
  ALNUM,
  LOWER,
  flaggedByStockRules,
  hits,
  randomChars,
  redact,
  scannerConfig,
  skip,
} from '../support/secret-fixtures';

// A GitHub-style token that the stock rules always flag.
const token = (): string => `ghp_${randomChars(36)}`;

// Lines with no credential shape, sized to a byte count.
const filler = (bytes: number): string => {
  const line = 'the quick brown fox jumps over the lazy dog 0123456789\n';

  return line.repeat(Math.ceil(bytes / line.length)).slice(0, bytes);
};

const postDecision = (tool: string, response: unknown) =>
  decide(
    { hook_event_name: 'PostToolUse', tool_name: tool, tool_response: response },
    { secretScanner: scannerConfig },
  );

bunTest.describe('C9 oversized output is scanned at both ends', () => {
  bunTest.test.skipIf(skip)('redacts a secret in the last megabyte', () => {
    const value = token();
    const text = `${filler(MAX_SCAN_BYTES + 512 * 1024)}\nexport GH_TOKEN=${value}\n`;
    const result = scanAndRedact(text, scannerConfig);

    bunTest.expect(result).toMatchObject({ ok: true });

    if (result.ok && !('skipped' in result)) {
      bunTest.expect(result.hits.length).toBeGreaterThan(0);
      bunTest.expect(result.redacted).not.toContain(value);
      bunTest.expect(result.unscannedBytes).toBeGreaterThan(0);
    }
  });

  bunTest.test.skipIf(skip)('redacts a secret in the first 3 MiB', () => {
    const value = token();
    const text = `export GH_TOKEN=${value}\n${filler(MAX_SCAN_BYTES + 512 * 1024)}`;
    bunTest.expect(redact(text)).not.toContain(value);
  });

  bunTest.test.skipIf(skip)('blocks the tool result when the secret is in the scanned part', () => {
    const value = token();
    const text = `${filler(MAX_SCAN_BYTES + 512 * 1024)}\nexport GH_TOKEN=${value}\n`;

    const decision = postDecision('Bash', { stdout: text });

    bunTest.expect(decision.kind).toBe('deny');
    bunTest.expect(decision.message).not.toContain(value);
    bunTest.expect(decision.message).toContain('not scanned');
  });

  bunTest.test.skipIf(skip)('warns about the unscanned middle when nothing is found', () => {
    const decision = postDecision('Bash', { stdout: filler(MAX_SCAN_BYTES + 512 * 1024) });

    bunTest.expect(decision.kind).toBe('warn');
    bunTest.expect(decision.rule).toBe('secret-scanner-skipped');
  });
});

bunTest.describe('C10 every tool result is scanned', () => {
  const responseCases: readonly (readonly [string, string, (text: string) => unknown])[] = [
    ['Grep', 'Grep content', (text) => ({ mode: 'content', content: text, numLines: 1 })],
    ['Grep', 'Grep matches', (text) => ({ matches: [{ file: 'a.txt', line: text }] })],
    ['Glob', 'Glob filenames', (text) => ({ filenames: [text], numFiles: 1 })],
    ['Task', 'Task result', (text) => ({ status: 'completed', content: [{ type: 'text', text }] })],
    ['mcp__docs__fetch', 'MCP text block', (text) => ({ content: [{ type: 'text', text }] })],
    ['WebSearch', 'WebSearch results', (text) => ({ results: [{ title: 't', snippet: text }] })],
    ['WebFetch', 'WebFetch result', (text) => ({ result: text, code: 200 })],
    [
      'NotebookRead',
      'notebook cells',
      (text) => ({ cells: [{ cell_type: 'code', source: text }] }),
    ],
    ['SomeNewTool', 'an unknown tool string', (text) => text],
    ['SomeNewTool', 'an unknown tool nested leaf', (text) => ({ a: { b: [{ c: text }] } })],
  ];

  for (const [tool, name, build] of responseCases) {
    bunTest.test.skipIf(skip)(`blocks a secret in ${name}`, () => {
      const value = token();
      const decision = postDecision(tool, build(`found export GH_TOKEN=${value} here`));

      bunTest.expect(decision.kind).toBe('deny');
      bunTest.expect(decision.rule).toBe('secrets-in-output');
      bunTest.expect(decision.message).not.toContain(value);
    });
  }

  bunTest.test.skipIf(skip)('allows an unknown tool result with no secret', () => {
    bunTest
      .expect(postDecision('SomeNewTool', { content: [{ type: 'text', text: filler(400) }] }).kind)
      .toBe('allow');
  });

  bunTest.test('allows an unknown tool result with nothing to scan', () => {
    bunTest.expect(postDecision('SomeNewTool', { ok: true, code: 200 }).kind).toBe('allow');
  });
});

// A draw that the stock rules flag when written plainly. Betterleaks has its own
// entropy floor, so a rare draw is not a secret to it in any spelling.
const detectable = (draw: () => string): string => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const value = draw();

    if (flaggedByStockRules(`api_key=${value}`)) {
      return value;
    }
  }

  throw new Error('no draw was flagged by the stock rules');
};

bunTest.describe('C11 URL-encoded secrets', () => {
  const encodedCases: readonly (readonly [string, (value: string) => string])[] = [
    ['a query value', (value) => `GET https://svc.acme-corp.net/v1?api_key=a%20b%3D${value}`],
    ['a lower-case escape', (value) => `https://svc.acme-corp.net/v1?api_key=a%20b%3d${value}`],
    ['a form body', (value) => `curl -d 'api_key=a%20b%3D${value}' https://x.net`],
  ];

  for (const [name, build] of encodedCases) {
    bunTest.test.skipIf(skip)(`redacts ${name}`, () => {
      const value = detectable(() => randomChars(32));
      const text = build(value);
      const out = redact(text);

      bunTest.expect(out).not.toContain(value);
      bunTest.expect(out).toContain('[REDACTED:');
      bunTest.expect(hits(text).length).toBeGreaterThan(0);
    });
  }

  bunTest.test.skipIf(skip)('redacts a secret whose decoded form is not in the original', () => {
    const value = randomChars(30, `${ALNUM}+/`);
    const encoded = encodeURIComponent(value);
    const text = `GET /cb?mode=live&api_key=${encoded}`;
    const out = redact(text);

    bunTest.expect(hits(text).length).toBeGreaterThan(0);
    bunTest.expect(out).not.toContain(encoded);
    bunTest.expect(out).not.toContain(value);
  });

  bunTest.test.skipIf(skip)('redacts a fully percent-encoded assignment', () => {
    const value = detectable(() => randomChars(32));

    const encoded = Array.from(`api_key=${value}`)
      .map((char) => `%${char.codePointAt(0)?.toString(16)}`)
      .join('');

    bunTest.expect(redact(`GET /?q=${encoded}`)).not.toContain(encoded);
  });

  bunTest.test.skipIf(skip)('leaves harmless encoded text alone', () => {
    bunTest.expect(hits('GET /search?q=hello%20world%21&lang=en')).toEqual([]);
    bunTest.expect(hits(`GET /?name=${randomChars(12, LOWER)}%20smith`)).toEqual([]);
  });
});
