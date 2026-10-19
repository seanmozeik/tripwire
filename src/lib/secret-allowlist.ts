// Built-in Betterleaks allowlist. Betterleaks keeps its maintained rule set
// (`[extend] useDefault`). Each entry below narrows one noisy rule to a shape
// that cannot hold a usable credential: a type label, a placeholder value, a
// content hash under a hash-like key, or a published demo token. Every
// context-dependent entry matches the whole line, so a secret that sits next
// to an allowed value on the same line is still reported.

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

// A line that holds only short words and punctuation. A long token on the
// line other than the key and value pair under test defeats the match.
const SHORT_TOKENS = `(?:${NOT_TOKEN}|${TOKEN}{1,19}(?:${NOT_TOKEN}|$))*`;

const lineWithPair = (keyPattern: string, valuePattern: string): string =>
  [
    `(?i)^${SHORT_TOKENS}[A-Za-z0-9_.-]{0,12}(?:${keyPattern})[A-Za-z0-9_.-]{0,10}`,
    String.raw`["'\x60]?\s*(?::=|=>|:|=)\s*["'\x60]?`,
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
const CAMEL_OWNERS = OWNER_WORDS.map((word) => `${word[0]?.toUpperCase() ?? ''}${word.slice(1)}`);
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const HEX_HASH = '[0-9a-f]{24}|[0-9a-f]{32}|[0-9a-f]{64}';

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

const PLACEHOLDER_HOST = String.raw`(?:localhost|127\.0\.0\.1|your-database-host|[a-z0-9.-]+\.invalid|(?:[a-z0-9-]+\.)*example(?:\.[a-z]{2,})?)`;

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
    description: 'An identifier passed as a call argument (openOrFail(d, password: password))',
    rules: ['generic-password'],
    target: 'match',
    regexes: [
      String.raw`(?i)^passw(?:or)?d[ \t]*:[ \t]*[A-Za-z_]+(?:\.[A-Za-z_]+)*[?!]?[ \t]*[,)]$`,
    ],
  },
  {
    description: 'Placeholder passwords in connection URIs',
    rules: ['generic-credential-uri'],
    regexes: ['(?i)^(?:pass|password|user|localpw|changeme|example|test|postgres)$'],
  },
  {
    description: 'Placeholder hosts in connection URIs',
    rules: ['generic-credential-uri'],
    target: 'match',
    regexes: [
      String.raw`(?i)^[a-z][a-z0-9+.-]*://[^:/@\s]*:[^/@\s]*@${PLACEHOLDER_HOST}(?::[0-9]{1,5})?(?:[/?#\s'"\x60,;)]|$)`,
    ],
  },
  {
    description: 'Published Supabase local-demo anon and service-role JWTs (issuer supabase-demo)',
    rules: ['jwt'],
    regexes: [
      String.raw`^eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJpc3MiOiJzdXBhYmFzZS1kZW1v[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}$`,
    ],
  },
  {
    description: 'Placeholder bearer tokens in curl examples',
    rules: ['curl-auth-header'],
    regexes: [
      String.raw`(?i)^(?:your[_-][a-z_-]*(?:token|key)[a-z_-]*|<[^<>\s]{1,40}>|\[[a-z_ -]{1,40}\]|x{3,})$`,
    ],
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
    regexes: [lineWithPair('file_?key', '[A-Za-z0-9]{22}')],
  },
  {
    description: 'Content hashes under hash-like keys',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [
      lineWithPair('cache_?key|slot_?key|sha-?(?:1|256|512)|hash|digest|etag|checksum', HEX_HASH),
    ],
  },
  {
    description: 'Hash values keyed by a SQL file name',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair(String.raw`[A-Za-z0-9_.-]{1,80}\.sql`, HEX_HASH)],
  },
  {
    description: 'Prompt cache keys',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [lineWithPair('prompt_cache_key', String.raw`[\w.:-]{10,150}`)],
  },
  {
    description: 'UUIDs under appAccountToken or owner-scoped id fields',
    rules: ['generic-api-key'],
    target: 'line',
    regexes: [
      lineWithPair(
        `appAccountToken|(?:${OWNER_ALTERNATION})_id|(?:${CAMEL_OWNERS.join('|')})Id`,
        UUID,
      ),
    ],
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
