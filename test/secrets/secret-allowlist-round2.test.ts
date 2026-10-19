import * as bunTest from 'bun:test';

import {
  ALNUM,
  LETTERS,
  LOWER,
  benignFlagged,
  entropicUuid,
  hits,
  randomChars,
  randomHex,
  redact,
  redactsSecret,
  skip,
} from '../support/secret-fixtures';

const PLACEHOLDERS = [
  'YOUR_TOKEN_HERE',
  'YOUR-TOKEN-HERE',
  'YOUR_API_KEY_HERE',
  'YOUR_API_TOKEN_HERE',
  'YOUR_ACCESS_TOKEN_HERE',
];

bunTest.describe('C1 a real header after a placeholder header', () => {
  for (const placeholder of PLACEHOLDERS) {
    const first = `Authorization: Bearer ${placeholder}`;

    redactsSecret(
      `a bearer after ${placeholder} in single quotes`,
      () => randomChars(30),
      (v) => `curl -H '${first}' -H 'Authorization: Bearer ${v}' https://api.acme-corp.net/v1`,
    );
    redactsSecret(
      `a bearer after ${placeholder} in double quotes`,
      () => randomChars(30),
      (v) => `curl -H "${first}" -H "Authorization: Bearer ${v}" https://api.acme-corp.net/v1`,
    );
    redactsSecret(
      `a bearer after ${placeholder} on a continued line`,
      () => randomChars(30),
      (v) =>
        `curl -H '${first}' \\\n  -H 'Authorization: Bearer ${v}' https://api.acme-corp.net/v1`,
    );
    redactsSecret(
      `a token header after ${placeholder}`,
      () => randomChars(30),
      (v) => `curl -H '${first}' -H 'Authorization: token ${v}' https://api.acme-corp.net/v1`,
    );
  }

  redactsSecret(
    'a Basic credential after a placeholder',
    () => Buffer.from(`${randomChars(14)}:${randomChars(14)}`).toString('base64'),
    (v) =>
      `curl -H 'Authorization: Bearer YOUR_TOKEN_HERE' -H 'Authorization: Basic ${v}' https://api.acme-corp.net/v1`,
  );
  redactsSecret(
    'the third header of three',
    () => randomChars(30),
    (v) =>
      `curl -H 'Authorization: Bearer YOUR_TOKEN_HERE' -H 'X-Trace: 1' -H 'Authorization: Bearer ${v}' https://api.acme-corp.net/v1`,
  );

  bunTest.test.skipIf(skip)('still allows two placeholder headers', () => {
    bunTest
      .expect(
        hits(
          `curl -H 'Authorization: Bearer YOUR_TOKEN_HERE' -H 'Authorization: Bearer <token>' https://api.example.com/v1`,
        ),
      )
      .toEqual([]);
  });

  bunTest.test.skipIf(skip)('still allows one placeholder header', () => {
    bunTest
      .expect(hits(`curl -H "Authorization: Bearer YOUR_API_KEY_HERE" https://api.example.com/v1`))
      .toEqual([]);
  });
});

bunTest.describe('C2 allowlisted key names must not hide real values', () => {
  redactsSecret(
    'a mixed-case CacheKey with hex',
    () => randomHex(32),
    (v) => `CacheKey: ${v}`,
  );
  redactsSecret(
    'a non-hex value under cacheKey',
    () => randomChars(40),
    (v) => `cacheKey = "${v}"`,
  );
  redactsSecret(
    'a non-hex value under cache_key',
    () => randomChars(40),
    (v) => `cache_key: ${v}`,
  );
  redactsSecret(
    'a 22 character value under fileKey with no figma on the line',
    () => randomChars(22),
    (v) => `{"fileKey": "${v}"}`,
  );
  redactsSecret(
    'a 22 character value under FILE_KEY with no figma on the line',
    () => randomChars(22),
    (v) => `FILE_KEY=${v}`,
  );
  redactsSecret(
    'a 22 character value under file_key with no figma on the line',
    () => randomChars(22),
    (v) => `file_key: ${v}`,
  );
  redactsSecret(
    'an sk key under prompt_cache_key',
    () => `sk-${randomChars(40)}`,
    (v) => `{"prompt_cache_key": "${v}"}`,
  );
  redactsSecret(
    'a ghp token under promptCacheKey',
    () => `ghp_${randomChars(36)}`,
    (v) => `promptCacheKey: "${v}"`,
  );
  redactsSecret(
    'a mixed-case value under prompt_cache_key',
    () => randomChars(32),
    (v) => `prompt_cache_key = ${v}`,
  );
  redactsSecret(
    'hex after a bare SECRET word before hash',
    () => randomHex(32),
    (v) => `SECRET hash: ${v}`,
  );
  redactsSecret(
    'hex after a bare token word before hash',
    () => randomHex(32),
    (v) => `token hash: ${v}`,
  );
  redactsSecret(
    'hex after a bare api word before cacheKey',
    () => randomHex(32),
    (v) => `api cacheKey: ${v}`,
  );
  redactsSecret(
    'a hash keyed by a SQL name with only a date prefix',
    () => randomHex(64),
    (v) => `20240101_rotate_api_keys.sql=${v}`,
  );
  redactsSecret(
    'a hash keyed by a timestamped SQL name that says keys',
    () => randomHex(64),
    (v) => `"20240101120000_rotate_api_keys.sql": "${v}"`,
  );
  redactsSecret(
    'a hash keyed by a SQL name that says secret',
    () => randomHex(64),
    (v) => `"20240101120000_add_secret_table.sql": "${v}"`,
  );

  benignFlagged(
    'a Figma file key on a line that names figma',
    () => `{"figma": true, "fileKey": "${randomChars(22)}"}`,
  );
  benignFlagged(
    'a Figma file key with figma after the pair',
    () => `fileKey: ${randomChars(22)} # figma`,
  );
  benignFlagged(
    'a lower-case prompt cache key id',
    () => `{"prompt_cache_key": "${randomChars(40, LOWER)}"}`,
  );
  benignFlagged('a prompt cache key UUID', () => `promptCacheKey: "${entropicUuid()}"`);
  benignFlagged(
    'a lower-case prompt cache key in an env line',
    () => `PROMPT_CACHE_KEY=${randomChars(40, LOWER)}`,
  );
  benignFlagged('a prompt cache key hex value', () => `PROMPT_CACHE_KEY=${randomHex(40)}`);
  benignFlagged('a 40 hex cacheKey', () => `"cacheKey": "${randomHex(40)}"`);
  benignFlagged('a cacheKey after a comma', () => `{"size": 12, "cacheKey": "${randomHex(32)}"}`);
  benignFlagged('a hash in an exported variable', () => `export CACHE_KEY=${randomHex(64)}`);
});

const digits = (): string => String(Math.floor(Math.random() * 90) + 10);
const word = (): string => randomChars(6, 'abcdefghijklmnopqrstuvwxyz');

bunTest.describe('C3 password identifiers cannot carry a password', () => {
  redactsSecret(
    'a camelCase value with digits',
    () => `${word()}Password${digits()}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'an admin prefix with a digit',
    () => `adminPassword${digits()}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a season name with a year',
    () => `summerPassword20${digits()}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a Pwd value with a year',
    () => `${word()}Pwd20${digits()}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a Passwd value with a digit',
    () => `${word()}Passwd${digits()}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a value in a map',
    () => `${word()}Password${digits()}`,
    (v) => `{password: ${v}, port: 5}`,
  );
  redactsSecret(
    'a snake_case value with an unknown prefix',
    () => `${word()}_password`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a password_<word> value',
    () => `password_${randomChars(8, 'abcdefghijklmnopqrstuvwxyz')}`,
    (v) => `password: ${v},`,
  );
  redactsSecret(
    'a qualified admin value with a digit',
    () => `admin.adminPassword${digits()}`,
    (v) => `password: ${v},`,
  );

  for (const identifier of [
    'userPassword',
    'dbPassword',
    'newPassword',
    'oldPassword',
    'confirmPassword',
    'currentPassword',
    'passwordConfirm',
    'passwordHash',
    'user_password',
    'db_password',
    'new_password',
    'confirm_password',
    'password_hash',
    'form.userPassword',
  ]) {
    bunTest.test.skipIf(skip)(`allows the identifier ${identifier}`, () => {
      bunTest.expect(hits(`login(host: h, password: ${identifier}, port: 1)`)).toEqual([]);
    });
  }
});

bunTest.describe('C1 to C3 neighbours stay redacted', () => {
  bunTest.test.skipIf(skip)('redacts a plain letters-only password label value', () => {
    const value = randomChars(14, LETTERS);
    bunTest.expect(redact(`connect(user: bob, password: ${value}, host: db)`)).not.toContain(value);
  });

  bunTest.test.skipIf(skip)('keeps ALNUM as an exported alphabet', () => {
    bunTest.expect(ALNUM.length).toBe(62);
  });
});
