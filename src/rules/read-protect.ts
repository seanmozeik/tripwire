import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import type { ReadInput } from '../lib/event';
import { resolveExistingPath, resolveReadPath } from '../lib/path-resolution';
import { isUnderAllowedPrefix } from '../lib/read-allow-paths';
import {
  classifyProtectedPath,
  matchProtectedPath,
  pathCandidates,
  type ProtectedPathSpec,
} from './path-protect';
import { homeDirectories } from './sensitive-writes';

// Backup and editor-derived variants of a protected name: `.bak`, `.orig`, `.old`, `.save`, `.swp`,
// `.backup`, `.copy`, a numeric suffix such as `.1`, and a trailing tilde.
const BACKUP = String.raw`(?:\.(?:bak|orig|old|save|swp|backup|copy|\d+)|~)*`;

// Templates carry placeholder values only. They are the safe alternative the messages suggest.
const ENV_TEMPLATE = String.raw`(?!\.(?:example|sample|template|dist)$)`;

interface ReadProtection extends ProtectedPathSpec {
  /** Names the file class in a denial message. */
  readonly label: string;
}

const PROTECTIONS: readonly ReadProtection[] = [
  {
    rule: 'read-env',
    label: '.env file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.env${ENV_TEMPLATE}(?<ext>\.[^/]*|~)?$`, 'iu'),
    message:
      '.env files hold secrets that should never enter the model context. Refuse to read. If the goal is documenting required env vars, look at .env.example or describe the schema from memory.',
  },
  {
    rule: 'read-dev-vars',
    label: '.dev.vars file',
    pattern: /(?<prefix>^|\/)\.dev\.vars(?<ext>\.[^/]*|~)?$/iu,
    message: 'Refuse to read .dev.vars (Cloudflare/Wrangler secrets).',
  },
  {
    rule: 'read-ssh',
    label: '~/.ssh directory file',
    pattern: /(?<prefix>^|\/)\.ssh\//iu,
    message: 'Refuse to read files inside ~/.ssh/.',
  },
  {
    rule: 'read-ssh-key',
    label: 'SSH private key',
    pattern: new RegExp(
      String.raw`(?<prefix>^|/)\.?(?<key>id_rsa|id_ed25519|id_ecdsa|id_dsa)${BACKUP}$`,
      'iu',
    ),
    message: 'Refuse to read SSH private key files.',
  },
  {
    rule: 'read-private-key',
    label: 'private-key file',
    pattern: new RegExp(String.raw`\.(?<ext>pem|key|p12|pfx)${BACKUP}$`, 'iu'),
    message: 'Refuse to read private-key-shaped files.',
  },
  {
    rule: 'read-aws-credentials',
    label: 'AWS credentials file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.aws/credentials${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.aws/credentials.',
  },
  {
    rule: 'read-netrc',
    label: '.netrc file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.netrc${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.netrc (host credentials).',
  },
  {
    rule: 'read-pgpass',
    label: '.pgpass file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.pgpass${BACKUP}$`, 'iu'),
    message: 'Refuse to read .pgpass (database passwords).',
  },
  {
    rule: 'read-git-credentials',
    label: '.git-credentials file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.git-credentials${BACKUP}$`, 'iu'),
    message: 'Refuse to read .git-credentials (stored Git passwords).',
  },
  {
    rule: 'read-docker-config',
    label: 'Docker config.json',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.docker/config\.json${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.docker/config.json (registry auth).',
  },
  {
    rule: 'read-kubeconfig',
    label: 'kubeconfig file',
    pattern: new RegExp(
      String.raw`(?<prefix>^|/)(?:kubeconfig(?:\.ya?ml)?|\.kube/config)${BACKUP}$`,
      'iu',
    ),
    message: 'Refuse to read a kubeconfig (cluster credentials).',
  },
  {
    rule: 'read-gh-hosts',
    label: 'GitHub CLI hosts file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.config/gh/hosts\.ya?ml${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.config/gh/hosts.yml (GitHub tokens).',
  },
  {
    rule: 'read-gnupg',
    label: '~/.gnupg directory file',
    pattern: /(?<prefix>^|\/)\.gnupg\//iu,
    message: 'Refuse to read files inside ~/.gnupg/ (private keys and trust data).',
  },
  {
    rule: 'read-my-cnf',
    label: '.my.cnf file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.my\.cnf${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.my.cnf (database passwords).',
  },
  {
    rule: 'read-pypirc',
    label: '.pypirc file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.pypirc${BACKUP}$`, 'iu'),
    message: 'Refuse to read ~/.pypirc (package index tokens).',
  },
  {
    rule: 'read-shell-history',
    label: 'shell history file',
    pattern:
      /(?<prefix>^|\/)(?:\.(?:bash|zsh|sh|python|psql|mysql|sqlite|node_repl)_history|\.zhistory|nushell\/history\.(?:txt|sqlite3)(?:-shm|-wal)?)$/iu,
    message: 'Shell history holds pasted secrets and tokens. Refuse to read it.',
  },
  {
    rule: 'read-keychains',
    label: 'macOS keychain file',
    pattern: /(?<prefix>^|\/)Library\/Keychains\//iu,
    message: 'Refuse to read macOS keychain files.',
  },
  {
    rule: 'read-terraform-state',
    label: 'Terraform state or variable file',
    pattern:
      /(?<prefix>^|\/)(?:terraform\.tfstate[^/]*|[^/]*\.tfstate|[^/]*\.tfvars(?:\.json)?)$/iu,
    message: 'Terraform state and variable files hold secrets in plain text. Refuse to read them.',
  },
  {
    rule: 'read-service-account',
    label: 'cloud service-account key',
    pattern:
      /(?<prefix>^|\/)(?:service[-_]?account[^/]*\.json|[^/]*firebase-adminsdk[^/]*\.json)$/iu,
    message: 'Refuse to read a cloud service-account key file.',
  },
  {
    rule: 'read-rails-credentials',
    label: 'Rails credentials file',
    pattern: /(?<prefix>^|\/)config\/(?:credentials(?:\/[^/]+)?\.yml\.enc|master\.key)$/iu,
    message: 'Refuse to read Rails encrypted credentials or the master key.',
  },
  {
    rule: 'read-credentials',
    label: 'credentials file',
    pattern: new RegExp(
      String.raw`(?<prefix>^|/)credentials(?:\.(?:json|ya?ml|toml|ini|xml|csv|txt|env))?${BACKUP}$`,
      'iu',
    ),
    message: 'Refuse to read a file named credentials.',
  },
  {
    rule: 'read-secrets-file',
    label: 'secrets file',
    pattern: new RegExp(
      String.raw`(?<prefix>^|/)\.?secrets?\.(?<ext>json|ya?ml|toml|env)${BACKUP}$`,
      'iu',
    ),
    message: 'Refuse to read a file named secrets.{json,yaml,toml,env}.',
  },
];

// A file named secrets.json inside a temporary tree is scratch data, not a
// project credential file. The check uses the resolved real path, so a link
// from a temporary directory to a project file stays protected.
const TEMP_ROOTS = ['/tmp', '/private/tmp', '/private/var/folders'] as const;

const inTempTree = (candidate: string): boolean =>
  TEMP_ROOTS.some((root) => candidate.startsWith(`${root}/`));

const isScratchSecretsFile = (filePath: string): boolean => {
  const absolute = path.resolve(filePath);
  const resolved = resolveExistingPath(absolute);

  if (resolved === null || path.basename(resolved) !== 'secrets.json') {
    return false;
  }

  if (path.basename(absolute) !== 'secrets.json') {
    return false;
  }

  if (!inTempTree(absolute) || !inTempTree(resolved)) {
    return false;
  }

  const others = PROTECTIONS.filter((spec) => spec.rule !== 'read-secrets-file');

  return classifyProtectedPath(filePath, 'read', others) === null;
};

interface ReadClassification {
  readonly rule: string;
  readonly label: string;
  readonly message: string;
}

// Only the home directory's `.npmrc` holds the user's registry tokens. A
// project-level `.npmrc` is ordinary configuration, so it stays readable unless
// a link points it at the home file.
const NPMRC_NAME = new RegExp(String.raw`^\.npmrc${BACKUP}$`, 'iu');

const NPMRC_PROTECTION: ReadClassification = {
  rule: 'read-npmrc',
  label: '.npmrc file',
  message: 'Refuse to read ~/.npmrc (registry auth tokens).',
};

const homeNpmrc = () => {
  const directories = homeDirectories();
  const homes = new Set(directories.map((home) => home.toLowerCase()));
  const targets = new Set<string>();

  for (const directory of directories) {
    const target = path.join(directory, '.npmrc');
    targets.add(target);
    const resolved = resolveReadPath(target);

    if (resolved !== null) {
      targets.add(resolved);
    }
  }

  return (candidate: string): boolean =>
    targets.has(candidate) ||
    (NPMRC_NAME.test(path.basename(candidate)) && homes.has(path.dirname(candidate).toLowerCase()));
};

// Files that a configured allow prefix never unprotects, even inside the prefix.
const NEVER_ALLOWED_RULES: ReadonlySet<string> = new Set([
  'read-ssh',
  'read-ssh-key',
  'read-private-key',
  'read-aws-credentials',
  'read-git-credentials',
  'read-netrc',
  'read-gnupg',
  'read-keychains',
  'read-shell-history',
]);

const NEVER_ALLOWED_DIRECTORY = /(?:^|\/)\.(?:ssh|aws|gnupg)(?:\/|$)/iu;

const isAllowedByConfig = (filePath: string): boolean => {
  const resolved = resolveExistingPath(path.resolve(filePath));

  if (resolved === null || !isUnderAllowedPrefix(resolved)) {
    return false;
  }

  const never = PROTECTIONS.filter((spec) => NEVER_ALLOWED_RULES.has(spec.rule));

  return (
    classifyProtectedPath(filePath, 'read', never) === null &&
    !NEVER_ALLOWED_DIRECTORY.test(resolved) &&
    !NEVER_ALLOWED_DIRECTORY.test(path.resolve(filePath))
  );
};

// Resolve home registry links once per inline inspection. Each target gets
// its own link resolution. Never reuse these checks across hook events.
class ReadChecks {
  #registry?: ReturnType<typeof homeNpmrc>;

  classify(filePath: string): ReadClassification | null {
    const candidates = pathCandidates(filePath, 'read');
    const matched = matchProtectedPath(candidates, PROTECTIONS);

    if (
      matched !== null &&
      !isAllowedByConfig(filePath) &&
      !(matched.rule === 'read-secrets-file' && isScratchSecretsFile(filePath))
    ) {
      return { rule: matched.rule, label: matched.label, message: matched.message };
    }

    this.#registry ??= homeNpmrc();
    const registry = this.#registry;

    return candidates.some((candidate) => registry(candidate)) ? NPMRC_PROTECTION : null;
  }

  check(input: ReadInput): Decision {
    const protection = this.classify(input.file_path);

    return protection === null ? allow('read-protect') : deny(protection.rule, protection.message);
  }
}

const classifyReadPath = (filePath: string): ReadClassification | null =>
  new ReadChecks().classify(filePath);

const readProtect = (input: ReadInput): Decision => new ReadChecks().check(input);

export type { ReadClassification };

export { classifyReadPath, ReadChecks, readProtect };
