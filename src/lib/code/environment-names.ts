// One allowlist for the environment variables that inline Python and JavaScript may read.
// A value that is read can reach the transcript, so a name must be known to hold ordinary
// settings. Secret-bearing names are not predictable (`DATABASE_URL`, `MYSQL_PWD`, `GITHUB_PAT`),
// which is why unknown names are refused rather than matched against a denylist.
const BENIGN_NAMES = new Set([
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'PATH',
  'PWD',
  'OLDPWD',
  'LANG',
  'LANGUAGE',
  'TERM',
  'COLORTERM',
  'TZ',
  'CI',
  'NODE_ENV',
  'BUN_ENV',
  'EDITOR',
  'VISUAL',
  'PAGER',
  'TMPDIR',
  'HOSTNAME',
  'SHLVL',
  'DEBUG',
  'NO_COLOR',
  'FORCE_COLOR',
  'GITHUB_ACTIONS',
  'CLAUDECODE',
  'CLAUDE_CODE_ENTRYPOINT',
  'CODEX_SANDBOX',
  'CODEX_CI',
  'CURSOR_AGENT',
]);

const BENIGN_PATTERNS = [
  /^LC_(?:ALL|CTYPE|COLLATE|MESSAGES|MONETARY|NUMERIC|TIME|PAPER|NAME|ADDRESS|TELEPHONE|MEASUREMENT|IDENTIFICATION)$/u,
  /^XDG_(?:CONFIG|DATA|STATE|CACHE|RUNTIME)_(?:HOME|DIR)$/u,
  /^XDG_(?:CONFIG|DATA)_DIRS$/u,
];

const isBenignEnvironmentName = (name: string): boolean =>
  BENIGN_NAMES.has(name) || BENIGN_PATTERNS.some((pattern) => pattern.test(name));

export { isBenignEnvironmentName };
