import * as bunTest from 'bun:test';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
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

// The published demo tokens from the Supabase local stack. `supabase start`
// signs them with a public secret, so the test rebuilds them with an HMAC and
// holds no literal key.
const DEMO_SECRET = 'super-secret-jwt-token-with-at-least-32-characters-long';

const signedJwt = (payload: string, secret: string): string => {
  const unsigned = `${base64Url('{"alg":"HS256","typ":"JWT"}')}.${base64Url(payload)}`;
  const signature = createHmac('sha256', secret).update(unsigned).digest('base64url');

  return `${unsigned}.${signature}`;
};

const demoJwt = (role: string): string =>
  signedJwt(`{"iss":"supabase-demo","role":"${role}","exp":1983812996}`, DEMO_SECRET);

// A token that keeps the demo issuer but is signed with a private secret.
const forgedDemoJwt = (payload: string): string => signedJwt(payload, randomChars(40));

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

// Betterleaks has its own randomness-sensitive floors. A control only tests the allowlist when the
// stock rule set flags the draw, so draw until it does.
const baselineDirectory = mkdtempSync(path.join(tmpdir(), 'tripwire-baseline-'));
const baselineConfig = path.join(baselineDirectory, 'baseline.toml');

await Bun.write(baselineConfig, '[extend]\nuseDefault = true\n');

bunTest.afterAll(() => {
  rmSync(baselineDirectory, { recursive: true, force: true });
});

const flaggedByStockRules = (text: string): boolean => {
  const result = scanAndRedact(text, { ...scannerConfig, configPath: baselineConfig });

  return result.ok && !('skipped' in result) && result.hits.length > 0;
};

const drawFlagged = (text: () => string): string => {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const candidate = text();

    if (flaggedByStockRules(candidate)) {
      return candidate;
    }
  }

  throw new Error('no draw was flagged by the stock rules');
};

const blocked = (name: string, text: () => string, rule?: string): void => {
  bunTest.test.skipIf(skip)(`still blocks ${name}`, () => {
    const found = hits(drawFlagged(text));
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
  benign('a Figma file key JSON field', () => `{"figma": true, "fileKey": "${randomChars(22)}"}`);

  for (const key of ['cacheKey', 'slot_key', 'sha256', 'hash', 'digest', 'etag']) {
    for (const length of [24, 32, 64]) {
      benign(`a ${length} hex hash under ${key}`, () => `  "${key}": "${randomHex(length)}",`);
    }
  }

  benign(
    'a hash keyed by a SQL file name',
    () => `"20240101120000_add_chat_table.sql": "${randomHex(64)}"`,
  );
  benign(
    'a prompt cache key',
    () => `{"prompt_cache_key": "chat-${randomChars(24, 'abcdefghijklmnopqrstuvwxyz0123456789')}"}`,
  );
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
    'a URI with a placeholder password on a real host',
    () => 'postgres://user:pass@db.corp.net/app',
  );
  benign(
    'a password identifier argument',
    () => 'login(host: h, password: userPassword, port: 1)\nopen(d, password: db_password)',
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

const redact = (text: string): string => {
  const result = scanAndRedact(text, scannerConfig);

  if (!result.ok || 'skipped' in result) {
    throw new Error('scan failed in test');
  }

  return result.redacted;
};

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

// Betterleaks cannot tell two findings on one line apart for a key-name entry,
// so the entry fails closed: the real secret beside an allowed value is always
// redacted. The allowed value may be redacted with it.
const pairBlocked = (
  name: string,
  length: number,
  build: (kept: string, secret: string) => string,
): void => {
  bunTest.test.skipIf(skip)(`redacts the second secret for ${name}`, () => {
    const kept = name.startsWith('fileKey') ? randomChars(22) : randomHex(32);
    let secret = randomChars(length);

    // Regenerate until Betterleaks reports the secret on its own.
    while (hits(build('0', secret)).length === 0) {
      secret = randomChars(length);
    }

    const out = redact(build(kept, secret));
    bunTest.expect(out).not.toContain(secret);
  });
};

bunTest.describe('allowlist hardening', () => {
  bunTest.describe('B1 exact Supabase demo tokens', () => {
    benign('the demo anon token in an env line', () => `SUPABASE_ANON_KEY=${demoJwt('anon')}`);
    benign(
      'the demo service-role token',
      () => `SUPABASE_SERVICE_ROLE_KEY=${demoJwt('service_role')}`,
    );
    blocked(
      'a demo-issuer service-role token with a private signature',
      () =>
        `SUPABASE_SERVICE_ROLE_KEY=${forgedDemoJwt('{"iss":"supabase-demo","role":"service_role","exp":1983812996}')}`,
      'jwt',
    );
    blocked(
      'a demo-issuer anon token with an extra claim',
      () =>
        `key: ${signedJwt(`{"iss":"supabase-demo","role":"anon","exp":1983812996,"ref":"${randomChars(12)}"}`, DEMO_SECRET)}`,
      'jwt',
    );
    blocked(
      'a token with the issuer supabase-demo-prod',
      () =>
        `key: ${forgedDemoJwt(`{"iss":"supabase-demo-prod","role":"service_role","ref":"${randomChars(10)}"}`)}`,
      'jwt',
    );
    blocked(
      'a token with a longer payload that starts like the demo payload',
      () =>
        `key: ${signedJwt(`{"iss":"supabase-demo","role":"service_role","exp":1983812996,"sub":"${randomChars(16)}"}`, DEMO_SECRET)}`,
      'jwt',
    );
  });

  bunTest.describe('B2 anchored hash key names', () => {
    const names = [
      'HASH_SECRET',
      'HASH_KEY',
      'SECRET_HASH',
      'PASSWORD_HASH_KEY',
      'API_HASH_TOKEN',
      'api_secret_hash',
      'webhook_hash_secret',
      'jwt_secret_hash',
      'encryption_hash_key',
      'signing_key_digest',
      'etag_secret',
      'SECRET_KEY_HASH_',
      'sha256_token',
      'checksum_key',
      'prompt_cache_key_token',
      'api_cache_key',
      'cacheKeyToken',
    ];

    for (const name of names) {
      blocked(`a hex value under ${name}`, () => `${name}=${randomHex(32)}`, 'generic-api-key');
      blocked(
        `a quoted hex value under ${name}`,
        () => `{"${name}": "${randomHex(64)}"}`,
        'generic-api-key',
      );
    }

    benign('a hash under contentHash', () => `"contentHash": "${randomHex(32)}"`);
    benign('a hash under file_hash', () => `file_hash = "${randomHex(64)}"`);
    benign('a hash under CACHE_KEY', () => `CACHE_KEY=${randomHex(32)}`);
  });

  bunTest.describe('B3 a second secret on the same line', () => {
    pairBlocked(
      'cacheKey then api_key 18',
      18,
      (kept, secret) => `cacheKey: ${kept} api_key: ${secret}`,
    );
    pairBlocked(
      'checksum then token 17',
      17,
      (kept, secret) => `checksum: ${kept} token: ${secret}`,
    );
    pairBlocked(
      'fileKey then apiKey 18',
      18,
      (kept, secret) => `fileKey: ${kept}, apiKey: ${secret}`,
    );
    pairBlocked(
      'json hash then api_key 19',
      19,
      (kept, secret) => `{"hash":"${kept}","api_key":"${secret}"}`,
    );
    pairBlocked(
      'api_key before cacheKey 18',
      18,
      (kept, secret) => `api_key: ${secret} cacheKey: ${kept}`,
    );
  });

  bunTest.describe('B4 connection URI passwords', () => {
    const uriCases: readonly (readonly [string, (pw: string) => string])[] = [
      [
        'an SSH tunnel to loopback',
        (pw) => `psql postgresql://prod_admin:${pw}@127.0.0.1:55432/prod`,
      ],
      [
        'a multi-host list starting at localhost',
        (pw) => `postgres://u:${pw}@localhost,real-host.corp.com`,
      ],
      ['a redis URI on localhost', (pw) => `redis://:${pw}@localhost`],
      ['the placeholder host', (pw) => `postgres://app:${pw}@your-database-host:5432/db`],
      ['an invalid-TLD host', (pw) => `postgres://app:${pw}@db.invalid/app`],
    ];

    for (const [name, build] of uriCases) {
      blocked(
        `a real password for ${name}`,
        () => build(randomChars(18)),
        'generic-credential-uri',
      );
    }
  });

  bunTest.describe('B5 password label values', () => {
    blocked(
      'a letters-only password in a call',
      () => `connect(user: bob, password: ${randomChars(14, LETTERS)}, host: db)`,
      'generic-password',
    );
    blocked(
      'a letters-only password in signIn',
      () => `signIn(email: e, password: ${randomChars(12, LETTERS)}, remember: true)`,
      'generic-password',
    );
    blocked(
      'an upper-case label with a letters-only value',
      () => `PASSWORD: ${randomChars(14, LETTERS)},`,
      'generic-password',
    );
    benign(
      'a camelCase identifier argument',
      () => 'login(host: h, password: userPassword, port: 1)',
    );
    benign('a snake_case identifier argument', () => 'login(host: h, password: db_password)');
  });

  bunTest.describe('B6 bearer placeholders', () => {
    blocked(
      'a your_<letters>_token value',
      () =>
        `curl -H "Authorization: Bearer your_${randomChars(12, LETTERS)}_token" https://api.acme-corp.net/v1`,
      'curl-auth-header',
    );
    benign(
      'a bearer shell variable',
      () => String.raw`curl -H "Authorization: Bearer \${TOKEN}" https://api.example.com/v1`,
    );
  });
});
