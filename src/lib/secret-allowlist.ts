// Built-in Betterleaks allowlist. Betterleaks keeps its maintained rule set
// (`[extend] useDefault`). Each entry narrows one noisy rule to a shape that
// cannot hold a usable credential. A `secret` or `match` entry tests the
// finding's own value. A `line` entry is used only when the key name decides
// the case, because the match drops the start of the key (`cacheKey` becomes
// `Key`). It needs exactly one pair on the line and no other token of ten
// characters or more, which Betterleaks could report as a second secret.

import { createHmac } from 'node:crypto';

type AllowlistTarget = 'secret' | 'match' | 'line';

interface AllowlistEntry {
  readonly description: string;
  readonly rules: readonly string[];
  readonly target?: AllowlistTarget | undefined;
  readonly regexes: readonly string[];
}

// One run of word characters that Betterleaks could take as a token.
const TOKEN = String.raw`[A-Za-z0-9_.+/=-]`;
const NOT_TOKEN = String.raw`[^A-Za-z0-9_.+/=-]`;

// A line that holds only words of nine characters or fewer and punctuation.
// Betterleaks needs ten characters for a generic value, so any other token of
// that length defeats the match.
const SHORT_TOKENS = `(?:${NOT_TOKEN}|${TOKEN}{1,9}(?:${NOT_TOKEN}|$))*`;

// The key pattern is anchored at both ends: it starts after a non-token
// character (or the line start) and must be followed by a quote or separator.
// A key such as `HASH_SECRET` or `api_cache_key` therefore never matches `hash`
// or `cache_key`.
const lineWithPair = (keyPattern: string, valuePattern: string): string =>
  [
    `^${SHORT_TOKENS}(?:${keyPattern})`,
    String.raw`["'\x60]?[ \t]*(?::=|=>|:|=)[ \t]*["'\x60]?`,
    `(?:${valuePattern})(?:${NOT_TOKEN}${SHORT_TOKENS})?$`,
  ].join('');

const OWNER_WORDS = [
  'user',
  'account',
  'app',
  'device',
  'session',
  'tenant',
  'org',
  'organization',
  'project',
  'request',
  'trace',
  'event',
  'customer',
  'order',
  'transaction',
  'product',
  'profile',
  'message',
  'thread',
  'conversation',
  'chat',
  'run',
  'job',
  'file',
  'object',
  'row',
  'record',
  'client',
  'team',
  'workspace',
  'post',
  'author',
  'owner',
  'parent',
  'entity',
  'group',
  'item',
  'node',
  'invoice',
  'subscription',
  'plan',
  'price',
  'payment',
  'task',
  'batch',
  'source',
  'target',
  'instance',
  'resource',
  'release',
  'build',
  'commit',
] as const;

const OWNER_ALTERNATION = OWNER_WORDS.join('|');
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const HEX_HASH = '(?i:[0-9a-f]{24}|[0-9a-f]{32}|[0-9a-f]{64})';

// Exact key names for content hashes. A name is allowed only when it is one of
// these or `<neutral word>Hash`. Betterleaks RE2 has no negative lookahead, so
// the neutral words are listed instead of rejecting secret, token, key, pass,
// salt, pepper, auth, and credential names.
const NEUTRAL_HASH_WORDS = [
  'content',
  'file',
  'blob',
  'tree',
  'commit',
  'chunk',
  'body',
  'image',
  'layer',
  'asset',
  'bundle',
  'source',
  'build',
  'input',
  'output',
  'lock',
  'manifest',
  'schema',
  'migration',
  'prompt',
  'message',
  'state',
  'config',
  'doc',
  'document',
  'text',
  'payload',
  'archive',
  'tarball',
] as const;

const HASH_KEYS = [
  'cache_?key',
  'slot_?key',
  'sha-?(?:1|256|512)',
  'hash',
  'digest',
  'etag',
  'checksum',
  `(?:${NEUTRAL_HASH_WORDS.join('|')})_?(?:hash|digest|checksum)`,
].join('|');

const PLACEHOLDER_PASSWORDS = [
  'local',
  'password',
  'changeme',
  'pass',
  'example',
  'test',
  'postgres',
];

const TYPE_LABELS = [
  'string',
  'bool',
  'boolean',
  'int',
  'number',
  'data',
  'any',
  'unknown',
  'void',
  'date',
  'url',
  'secret',
  'securestring',
  'chararray',
  'bytearray',
];

// An identifier that names a password but cannot be one: `password` itself,
// camelCase such as `userPassword`, or snake_case such as `db_password`. A
// letters-only value that holds no password word never matches, so a real
// password written in the same label form stays reported.

const PASSWORD_WORD = '(?:Password|Passwd|Pwd)';

const PASSWORD_IDENTIFIER = [
  '(?i:password|passwd|pwd)',
  `(?:[a-z][a-z0-9]{0,15}${PASSWORD_WORD}|(?:password|passwd|pwd)[A-Z])[A-Za-z0-9]{0,15}`,
  '[a-z0-9]{1,15}_(?:password|passwd|pwd)(?:_[a-z0-9]{1,15})?',
  '(?:password|passwd|pwd)_[a-z0-9]{1,15}',
].join('|');

// The public Supabase local-development JWT secret and the two keys that
// `supabase start` derives from it. Both keys are rebuilt from the header, the
// payload, and the HMAC, so the source holds no token literal and the
// allowlist matches each full token and nothing else.
const SUPABASE_DEMO_JWT_SECRET = 'super-secret-jwt-token-with-at-least-32-characters-long';

const base64Url = (value: string): string => Buffer.from(value).toString('base64url');

const supabaseDemoJwt = (role: 'anon' | 'service_role'): string => {
  const unsigned = [
    base64Url('{"alg":"HS256","typ":"JWT"}'),
    base64Url(`{"iss":"supabase-demo","role":"${role}","exp":1983812996}`),
  ].join('.');

  const signature = createHmac('sha256', SUPABASE_DEMO_JWT_SECRET)
    .update(unsigned)
    .digest('base64url');

  return `${unsigned}.${signature}`;
};

const escapeRegex = (value: string): string =>
  value.replaceAll(/[$()*+.?[\\\]^{|}]/gu, String.raw`\$&`);

const SUPABASE_DEMO_JWTS = (['anon', 'service_role'] as const).map((role) => supabaseDemoJwt(role));

// Placeholder bearer values that Betterleaks can read as a token.
const BEARER_PLACEHOLDERS = [
  'YOUR_TOKEN_HERE',
  'YOUR-TOKEN-HERE',
  'YOUR_API_KEY_HERE',
  'YOUR-API-KEY-HERE',
  'YOUR_API_TOKEN_HERE',
  'YOUR_ACCESS_TOKEN_HERE',
  '<token>',
  `\${TOKEN}`,
  '$TOKEN',
];

const DEFAULT_ALLOWLIST: readonly AllowlistEntry[] = [
  {
    description: 'Trivial local placeholder passwords',
    rules: ['generic-password'],
    regexes: [`(?i)^(?:${PLACEHOLDER_PASSWORDS.join('|')})$`],
  },
  {
    description: 'A type name after a password label (password: String?)',
    rules: ['generic-password'],
    regexes: [`(?i)^(?:${TYPE_LABELS.join('|')})[?!]?$`],
  },
  {
    description:
      'A password identifier passed as a call argument (openOrFail(d, password: password))',
    rules: ['generic-password'],
    target: 'match',
    regexes: [
      String.raw`^(?i:passw(?:or)?d)[ \t]*:[ \t]*(?:[A-Za-z_][A-Za-z0-9_]{0,31}\.){0,3}(?:${PASSWORD_IDENTIFIER})[?!]?[ \t]*[,)]$`,
    ],
  },
  {
    description: 'Placeholder passwords in connection URIs, on any host',
    rules: ['generic-credential-uri'],
    regexes: ['(?i)^(?:pass|password|user|localpw|changeme|example|test|postgres|local)$'],
  },
  {
    description: 'Published Supabase local-demo anon and service-role JWTs (exact tokens)',
    rules: ['jwt'],
    regexes: SUPABASE_DEMO_JWTS.map((token) => `^${escapeRegex(token)}$`),
  },
  {
    description: 'Placeholder bearer tokens in curl examples (exact values)',
    rules: ['curl-auth-header'],
    regexes: [`(?i)^(?:${BEARER_PLACEHOLDERS.map((value) => escapeRegex(value)).join('|')})$`],
  },
  {
    description: 'Figma file keys in figma.com URLs',
    rules: ['generic-api-key'],
    target: 'match',
    regexes: [String.raw`(?i)figma\.com/[a-z]+/[A-Za-z0-9]{22}(?:[/?#"'\s)]|$)`],
  },
  {
    description: 'Figma file keys in fileKey fields',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair('(?i:file_?key)', '[A-Za-z0-9]{22}')],
  },
  {
    description: 'Content hashes under exact hash-like keys',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair(`(?i:${HASH_KEYS})`, HEX_HASH)],
  },
  {
    description: 'Hash values keyed by a SQL migration file name',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair(String.raw`[0-9]{1,14}[_-][A-Za-z0-9_.-]{1,80}\.sql`, HEX_HASH)],
  },
  {
    description: 'Prompt cache keys',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair('(?i:prompt_?cache_?key)', String.raw`[\w.:-]{10,150}`)],
  },
  {
    description: 'UUIDs under appAccountToken or owner-scoped id fields',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair(`(?i:app_?account_?token|(?:${OWNER_ALTERNATION})_?id)`, UUID)],
  },
];

const tomlString = (value: string): string => JSON.stringify(value);

const renderEntry = (entry: AllowlistEntry): string =>
  [
    '[[allowlists]]',
    `description = ${tomlString(entry.description)}`,
    `targetRules = [${entry.rules.map(tomlString).join(', ')}]`,
    `regexTarget = ${tomlString(entry.target ?? 'secret')}`,
    `regexes = [${entry.regexes.map(tomlString).join(', ')}]`,
  ].join('\n');

// Betterleaks reads this file with `--config`. The default rule set stays
// active through `useDefault`.
const renderBetterleaksConfig = (extra: readonly AllowlistEntry[] = []): string =>
  [
    'title = "tripwire betterleaks config"',
    '',
    '[extend]',
    'useDefault = true',
    '',
    ...[...DEFAULT_ALLOWLIST, ...extra].flatMap((entry) => [renderEntry(entry), '']),
  ].join('\n');

export type { AllowlistEntry, AllowlistTarget };

export { DEFAULT_ALLOWLIST, renderBetterleaksConfig };
