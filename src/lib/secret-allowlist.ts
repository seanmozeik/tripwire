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

// The key must be the first thing in its segment. It follows the line start, a
// bracket, comma, semicolon or list dash (after short words only), or a
// declaration keyword, so a preceding bare word such as `SECRET hash:` or
// `api cacheKey:` never gives the key its allowance. It must be followed by a
// quote or separator. A key such as `HASH_SECRET` or `api_cache_key` therefore
// never matches `hash` or `cache_key`.
const DECLARATION = String.raw`(?:(?:export|const|let|var|set|final|val|readonly|private|public|static)[ \t]+)*`;
const KEY_ANCHOR = String.raw`(?:${TOKEN}{1,9})?[{,;(\[]`;
const KEY_HEAD = String.raw`[ \t]*["'\x60]?${DECLARATION}["'\x60]?`;

interface PairContext {
  // What may precede the key: nothing, or short words that end at an anchor.
  readonly head: string;
  // What may follow the value, after a separator.
  readonly tail: string;
}

const pairBody = (keyPattern: string, valuePattern: string, context: PairContext): string =>
  [
    `^${context.head}${KEY_HEAD}(?:${keyPattern})`,
    String.raw`["'\x60]?[ \t]*(?::=|=>|:|=)[ \t]*["'\x60]?`,
    `(?:${valuePattern})${context.tail}$`,
  ].join('');

const PLAIN_HEAD = String.raw`(?:${SHORT_TOKENS}${KEY_ANCHOR}|[ \t]*-[ \t]+)?`;
const PLAIN_TAIL = `(?:${NOT_TOKEN}${SHORT_TOKENS})?`;

// With `requiredWord`, the line must also hold that word as a token of its own,
// before or after the pair. RE2 has no lookahead, so the word is placed in each
// position.
const lineWithPair = (
  keyPattern: string,
  valuePattern: string,
  requiredWord?: string,
): readonly string[] => {
  if (requiredWord === undefined) {
    return [pairBody(keyPattern, valuePattern, { head: PLAIN_HEAD, tail: PLAIN_TAIL })];
  }

  const word = `(?i:${requiredWord})`;

  return [
    pairBody(keyPattern, valuePattern, {
      head: `(?:${SHORT_TOKENS}${word}${SHORT_TOKENS}${KEY_ANCHOR}|${SHORT_TOKENS}${word}${NOT_TOKEN}*)`,
      tail: PLAIN_TAIL,
    }),
    pairBody(keyPattern, valuePattern, {
      head: PLAIN_HEAD,
      tail: `${NOT_TOKEN}${SHORT_TOKENS}${word}${SHORT_TOKENS}`,
    }),
  ];
};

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
const HEX_HASH = '(?i:[0-9a-f]{24}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})';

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

// Cache and slot keys are matched in their three code spellings only. A mixed
// spelling such as `CacheKey` is not one of them.
const CACHE_KEYS = 'cacheKey|cache_key|CACHE_KEY|slotKey|slot_key|SLOT_KEY';

const HASH_KEYS = [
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

// An identifier that names a password but cannot be one: `password` itself, or
// a code-style name made of a known prefix and a password word (`userPassword`,
// `db_password`), with an optional known suffix (`passwordConfirm`). It holds
// letters and underscores only: a digit, a name outside the prefix list, or an
// arbitrary word after the password word (`my_password`, `password_summer`)
// can be the password itself, so it stays reported.

const CODE_PREFIXES = [
  'user',
  'db',
  'new',
  'old',
  'confirm',
  'current',
  'repeat',
  'reset',
  'form',
  'input',
  'raw',
  'plain',
  'hashed',
  'login',
  'signup',
  'auth',
];

const CODE_SUFFIXES = [
  'confirm',
  'confirmation',
  'hash',
  'input',
  'field',
  'value',
  'text',
  'error',
  'repeat',
  'again',
  'state',
  'ref',
];

const capitalized = (word: string): string => `${word.slice(0, 1).toUpperCase()}${word.slice(1)}`;
const PREFIX_ALTERNATION = CODE_PREFIXES.join('|');
const SNAKE_SUFFIXES = CODE_SUFFIXES.join('|');
const CAMEL_SUFFIXES = CODE_SUFFIXES.map((word) => capitalized(word)).join('|');
const PASSWORD_WORD = '(?:Password|Passwd|Pwd)';

const PASSWORD_IDENTIFIER = [
  '(?i:password|passwd|pwd)',
  `(?:${PREFIX_ALTERNATION})${PASSWORD_WORD}(?:${CAMEL_SUFFIXES})?`,
  `(?:${PREFIX_ALTERNATION})_(?:password|passwd|pwd)(?:_(?:${SNAKE_SUFFIXES}))?`,
  `(?:password|passwd|pwd)(?:${CAMEL_SUFFIXES})`,
  `(?:password|passwd|pwd)_(?:${SNAKE_SUFFIXES})`,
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

// A prompt cache key value: hex, a UUID, or 8 to 64 lower-case id characters
// that do not start like a credential. RE2 has no lookahead, so the prefixes
// are excluded with a trie: each character either leaves the trie (and the
// rest is free) or follows a prefix that is not complete yet.
const SECRET_LIKE_PREFIXES = [
  'sk-',
  'sk_',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'github_pat',
  'xox',
  'npm_',
  'glpat',
  'pk_',
  'rk_',
  'whsec',
  'akia',
  'asia',
  'eyj',
  'aiza',
  'ya29',
  'hf_',
  'secret',
  'token',
  'bearer',
  'key-',
  'key_',
];

const ID_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789_-';

const charClass = (chars: readonly string[]): string =>
  `[${chars.map((char) => (char === '-' ? String.raw`\-` : char)).join('')}]`;

interface PrefixNode {
  readonly children: Map<string, PrefixNode>;
  terminal: boolean;
}

const avoidPrefixes = (prefixes: readonly string[]): string => {
  const root: PrefixNode = { children: new Map(), terminal: false };

  for (const prefix of prefixes) {
    let node = root;

    for (const char of prefix) {
      const next = node.children.get(char) ?? { children: new Map(), terminal: false };
      node.children.set(char, next);
      node = next;
    }

    node.terminal = true;
  }

  const rest = `${charClass(ID_ALPHABET.split(''))}{0,60}`;

  const build = (node: PrefixNode): string => {
    const free = ID_ALPHABET.split('').filter((char) => !node.children.has(char));
    const branches = [`${charClass(free)}${rest}`];

    for (const [char, child] of node.children) {
      if (!child.terminal) {
        branches.push(`${char === '-' ? String.raw`\-` : char}(?:${build(child)})`);
      }
    }

    return branches.join('|');
  };

  return build(root);
};

const PROMPT_CACHE_VALUE = [UUID, HEX_HASH, `(?:${avoidPrefixes(SECRET_LIKE_PREFIXES)})`].join('|');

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
      String.raw`^(?i:passw(?:or)?d)[ \t]*:[ \t]*(?:[A-Za-z_]{1,20}\.){0,3}(?:${PASSWORD_IDENTIFIER})[?!]?[ \t]*[,)]$`,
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
    description: 'Figma file keys in fileKey fields on a line that names figma',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: lineWithPair('fileKey|file_key|FILE_KEY', '[A-Za-z0-9]{22}', 'figma'),
  },
  {
    description: 'Content hashes under exact hash-like keys',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: lineWithPair(`(?i:${HASH_KEYS})`, HEX_HASH),
  },
  {
    description: 'Cache and slot keys: pure hex of a hash length',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: lineWithPair(CACHE_KEYS, HEX_HASH),
  },
  {
    description: 'Prompt cache keys: hex, UUID, or a lower-case id that is not a secret prefix',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: lineWithPair('prompt_cache_key|promptCacheKey|PROMPT_CACHE_KEY', PROMPT_CACHE_VALUE),
  },
  {
    description: 'UUIDs under appAccountToken or owner-scoped id fields',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: lineWithPair(`(?i:app_?account_?token|(?:${OWNER_ALTERNATION})_?id)`, UUID),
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
