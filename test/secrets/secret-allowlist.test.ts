import * as bunTest from 'bun:test';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { DEFAULT_ALLOWLIST, renderBetterleaksConfig } from '../../src/lib/secret-allowlist';
import { scanAndRedact } from '../../src/lib/secrets';

// These tests run the real Betterleaks binary against synthetic text. Every
// high-entropy value is generated here, so no fixture holds a real credential.

const betterleaks = Bun.which('betterleaks');
const scannerConfig = { executable: betterleaks ?? 'betterleaks', timeoutMs: 20_000 } as const;

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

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

// Regenerate until the value has realistic entropy, so a true-positive control
// cannot pass or fail on the luck of one draw.
const randomChars = (length: number, alphabet: string = ALNUM): string => {
  const floor = Math.min(3.7, 0.93 * Math.log2(Math.min(alphabet.length, length)));

  for (;;) {
    const bytes = randomBytes(length);
    const value = Array.from(bytes, (byte) => alphabet[byte % alphabet.length]).join('');

    if (entropy(value) >= floor) {
      return value;
    }
  }
};

// Low-entropy draws fall under Betterleaks's own entropy floor, so controls
// draw until the value is realistic.
const entropicUuid = (): string => {
  for (;;) {
    const value = randomUUID();

    if (entropy(value.replaceAll('-', '')) >= 3.6) {
      return value;
    }
  }
};

const randomHex = (length: number): string => randomChars(length, '0123456789abcdef');

const base64Url = (value: string): string => Buffer.from(value).toString('base64url');

const hits = (text: string): readonly string[] => {
  const result = scanAndRedact(text, scannerConfig);

  if (!result.ok || 'skipped' in result) {
    throw new Error('scan failed in test');
  }

  return result.hits.map((hit) => hit.rule);
};

// A published demo token from the Supabase local stack. It is built from the
// public header and issuer, with a random signature, so the test holds no
// literal key.
const demoJwt = (role: string): string =>
  [
    base64Url('{"alg":"HS256","typ":"JWT"}'),
    base64Url(`{"iss":"supabase-demo","role":"${role}","exp":1983812996}`),
    randomChars(43, `${ALNUM}-_`),
  ].join('.');

const otherJwt = (): string =>
  [
    base64Url('{"alg":"HS256","typ":"JWT"}'),
    base64Url(`{"iss":"acme-prod-${randomChars(8)}","role":"admin","exp":1983812996}`),
    randomChars(43, `${ALNUM}-_`),
  ].join('.');

const skip = betterleaks === null;

if (skip) {
  process.stderr.write('secret-allowlist tests skipped: betterleaks is not on PATH\n');
}

const benign = (name: string, text: () => string): void => {
  bunTest.test.skipIf(skip)(`allows ${name}`, () => {
    bunTest.expect(hits(text())).toEqual([]);
  });
};

const blocked = (name: string, text: () => string, rule?: string): void => {
  bunTest.test.skipIf(skip)(`still blocks ${name}`, () => {
    const found = hits(text());
    bunTest.expect(found.length).toBeGreaterThan(0);

    if (rule !== undefined) {
      bunTest.expect(found).toContain(rule);
    }
  });
};

bunTest.describe('generated Betterleaks config', () => {
  bunTest.test('renders every entry and extends the default rule set', () => {
    const config = renderBetterleaksConfig();
    bunTest.expect(config).toContain('useDefault = true');
    bunTest.expect(config.match(/\[\[allowlists\]\]/gu)).toHaveLength(DEFAULT_ALLOWLIST.length);
  });

  bunTest.test('appends inline allowlists after the defaults', () => {
    const config = renderBetterleaksConfig([
      { description: 'extra', rules: ['generic-api-key'], regexes: ['^synthetic$'] },
    ]);

    bunTest.expect(config.trimEnd().endsWith('regexes = ["^synthetic$"]')).toBe(true);
  });

  bunTest.test.skipIf(skip)('passes betterleaks config check', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'tripwire-allowlist-check-'));

    try {
      const file = path.join(dir, 'betterleaks.toml');
      await Bun.write(file, renderBetterleaksConfig());
      const proc = Bun.spawnSync([scannerConfig.executable, 'config', 'check', '-c', file]);
      bunTest.expect(proc.exitCode).toBe(0);
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

bunTest.describe('default allowlist: benign hits', () => {
  benign('a Swift password type label', () => '  var password: String?');
  benign(
    'a Kotlin password type label',
    () => 'val password: String = ""\nclass Login(val password: String)',
  );
  benign('a password call argument label', () => 'let db = try openOrFail(d, password: password)');
  benign('a password sign-in parameter', () => 'const signIn = (password) => api.signIn(password)');
  benign('a Postgres helper default', () => "pg_password := 'local'");
  benign(
    'a self-referencing password',
    () => 'password = password\npassword = password\npassword = password',
  );

  for (const placeholder of ['changeme', 'pass', 'example', 'test', 'postgres', 'local']) {
    benign(
      `the placeholder password ${placeholder}`,
      () => `PGPASSWORD=${placeholder}\npassword: '${placeholder}'`,
    );
  }

  benign(
    'a Figma file key in a design URL',
    () => `https://www.figma.com/design/${randomChars(22)}/Mock-Up?node-id=12-34`,
  );
  benign('a Figma file key in a file URL', () => `see figma.com/file/${randomChars(22)}/Title`);
  benign('a Figma file key JSON field', () => `{"fileKey": "${randomChars(22)}"}`);

  for (const key of ['cacheKey', 'slot_key', 'sha256', 'hash', 'digest', 'etag']) {
    for (const length of [24, 32, 64]) {
      benign(`a ${length} hex hash under ${key}`, () => `  "${key}": "${randomHex(length)}",`);
    }
  }

  benign(
    'a hash keyed by a SQL file name',
    () => `"0007_add_chat_table_key.sql": "${randomHex(64)}"`,
  );
  benign('a prompt cache key', () => `{"prompt_cache_key": "chat-${randomChars(24)}"}`);
  benign('an app account token UUID', () => `appAccountToken: "${randomUUID()}"`);
  benign(
    'a UUID under a user id field',
    () => `"user_id": "${randomUUID()}"\nsessionId = '${randomUUID()}'`,
  );

  benign(
    'a localhost URI with a placeholder password',
    () => 'DATABASE_URL=postgres://user:pass@localhost:5432/db',
  );
  benign(
    'a loopback URI with the postgres password',
    () => 'postgresql://postgres:postgres@127.0.0.1:54322/postgres',
  );
  benign('an invalid-TLD URI', () => 'http://user:password@db.invalid/app');
  benign('an example-host URI', () => 'postgres://user:localpw@db.example.com/app');
  benign(
    'a URI with a placeholder host',
    () => `postgres://app:${randomChars(14)}@your-database-host:5432/db`,
  );

  benign('the Supabase demo anon JWT', () => `SUPABASE_ANON_KEY=${demoJwt('anon')}`);
  benign('the Supabase demo service-role JWT', () => `service_role: ${demoJwt('service_role')}`);

  benign(
    'a curl bearer placeholder',
    () => 'curl -H "Authorization: Bearer YOUR_TOKEN_HERE" https://api.example.com/v1',
  );
  benign(
    'a curl angle-bracket placeholder',
    () => 'curl -H "Authorization: Bearer <token>" https://api.example.com/v1',
  );
});

bunTest.describe('default allowlist: true positives', () => {
  blocked(
    'a realistic password literal',
    () => `password = "${randomChars(14, `${ALNUM}#$%`)}"`,
    'generic-password',
  );
  blocked(
    'an unquoted password with digits',
    () => `password: ${randomChars(6)}9${randomChars(6)}`,
    'generic-password',
  );
  blocked(
    'an OpenAI-style sk key',
    () => `OPENAI_API_KEY=sk-proj-${randomChars(48, `${ALNUM}_-`)}`,
  );
  blocked(
    'an AWS key pair',
    () =>
      `aws_access_key_id = AKIA${randomChars(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}\naws_secret_access_key = ${randomChars(40, `${ALNUM}+/`)}`,
  );
  blocked('an npm auth token', () => `//registry.npmjs.org/:_authToken=npm_${randomChars(36)}`);
  blocked('a GitHub token', () => `export GH_TOKEN=ghp_${randomChars(36)}`);
  blocked(
    'a private key block',
    () =>
      `-----BEGIN RSA PRIVATE KEY-----\n${Array.from({ length: 12 }, () => randomChars(64, `${ALNUM}+/`)).join('\n')}\n-----END RSA PRIVATE KEY-----`,
  );
  blocked(
    'a real-looking postgres URL',
    () =>
      `DATABASE_URL=postgres://svc_app:${randomChars(18)}@db-${randomChars(6).toLowerCase()}.internal-corp.net:5432/app`,
    'generic-credential-uri',
  );
  blocked('a JWT from another issuer', () => `token: ${otherJwt()}`, 'jwt');
  blocked(
    'a curl bearer token with real entropy',
    () => `curl -H "Authorization: Bearer ${randomChars(32)}" https://api.acme-corp.net/v1`,
  );
  blocked(
    'a 32 hex API key under api_key',
    () => `api_key = "${randomHex(32)}"`,
    'generic-api-key',
  );
  blocked(
    'a 22 character key under api_key',
    () => `{"api_key": "${randomChars(22)}"}`,
    'generic-api-key',
  );
  blocked('a secret_id UUID', () => `secret_id: "${entropicUuid()}"`);

  blocked(
    'a real secret on the same line as an allowed hash',
    () => `{"cacheKey":"${randomHex(32)}","api_key":"${randomChars(40)}"}`,
    'generic-api-key',
  );
  blocked(
    'a real secret on the same line as an allowed file key',
    () => `{"fileKey":"${randomChars(22)}","api_key":"${randomChars(40)}"}`,
    'generic-api-key',
  );
  blocked(
    'a real secret on the same line as a placeholder password',
    () => `password: 'changeme' client_secret = "${randomChars(40)}"`,
  );
  blocked(
    'a hex value under a non-hash key name',
    () => `secret_key: ${randomHex(64)}`,
    'generic-api-key',
  );
});
