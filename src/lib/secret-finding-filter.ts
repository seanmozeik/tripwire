// Findings that code drops after Betterleaks reports them. The Betterleaks
// allowlist is regex only (RE2: no lookahead, no way to exclude a substring),
// so a rule that needs "does not contain" runs here.

interface ReportedFinding {
  readonly RuleID: string;
  readonly StartLine: number;
  readonly Secret: string;
}

// A migration lock entry: a timestamped SQL file name keyed to a content hash
// and nothing else on the line, as in `"20240101120000_add_chat.sql": "<hex>"`.
const MIGRATION_HASH_LINE =
  /^[\s{[]*["'`]?(?<name>\d{12,14}_[a-z0-9_]{1,60}\.sql)["'`]?\s*(?::=|=>|:|=)\s*["'`]?(?<hash>(?:[0-9a-fA-F]{24}|[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}))["'`]?[\s,;}\]]*$/u;

// A file name that mentions one of these is not a plain migration name.
const CREDENTIAL_WORDS = ['key', 'secret', 'token', 'password', 'credential'] as const;

const isMigrationHash = (finding: ReportedFinding, lines: readonly string[]): boolean => {
  if (finding.RuleID !== 'generic-api-key') {
    return false;
  }

  const match = MIGRATION_HASH_LINE.exec(lines[finding.StartLine - 1] ?? '');
  const name = match?.groups?.['name'];
  const hash = match?.groups?.['hash'];

  return (
    name !== undefined &&
    hash !== undefined &&
    hash.toLowerCase() === finding.Secret.toLowerCase() &&
    !CREDENTIAL_WORDS.some((word) => name.includes(word))
  );
};

const dropBenignFindings = <T extends ReportedFinding>(
  findings: readonly T[],
  text: string,
): T[] => {
  if (!findings.some((finding) => finding.RuleID === 'generic-api-key')) {
    return [...findings];
  }

  const lines = text.split('\n');

  return findings.filter((finding) => !isMigrationHash(finding, lines));
};

export { dropBenignFindings };
