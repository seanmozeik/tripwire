import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import type { ReadInput } from '../lib/event';
import { resolveExistingPath } from '../lib/path-resolution';
import { classifyProtectedPath, type ProtectedPathSpec } from './path-protect';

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
    rule: 'read-npmrc',
    label: '.npmrc file',
    pattern: new RegExp(String.raw`(?<prefix>^|/)\.npmrc${BACKUP}$`, 'iu'),
    message: 'Refuse to read .npmrc (registry auth tokens).',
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

// The one answer to "would the Read tool refuse this path": the Bash read rule shares it.
const classifyReadPath = (filePath: string): ReadClassification | null => {
  const protection = classifyProtectedPath(filePath, 'read', PROTECTIONS);

  if (protection === null) {
    return null;
  }

  if (protection.rule === 'read-secrets-file' && isScratchSecretsFile(filePath)) {
    return null;
  }

  const spec = PROTECTIONS.find((candidate) => candidate.rule === protection.rule);

  return {
    rule: protection.rule,
    label: spec?.label ?? 'protected file',
    message: protection.message,
  };
};

const readProtect = (input: ReadInput): Decision => {
  const protection = classifyReadPath(input.file_path);

  return protection === null ? allow('read-protect') : deny(protection.rule, protection.message);
};

export type { ReadClassification };

export { classifyReadPath, readProtect };
