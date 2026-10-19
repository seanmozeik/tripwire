import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import type { ReadInput } from '../lib/event';
import { resolveExistingPath } from '../lib/path-resolution';
import { classifyProtectedPath, type ProtectedPathSpec } from './path-protect';

const PROTECTIONS: readonly ProtectedPathSpec[] = [
  {
    rule: 'read-env',
    pattern: /(?<prefix>^|\/)\.env(?<ext>\.[^/]+)?$/u,
    message:
      '.env files hold secrets that should never enter the model context. Refuse to read. If the goal is documenting required env vars, look at .env.example or describe the schema from memory.',
  },
  {
    rule: 'read-dev-vars',
    pattern: /(?<prefix>^|\/)\.dev\.vars(?<ext>\.[^/]+)?$/u,
    message: 'Refuse to read .dev.vars (Cloudflare/Wrangler secrets).',
  },
  {
    rule: 'read-ssh',
    pattern: /(?<prefix>^|\/)\.ssh\//u,
    message: 'Refuse to read files inside ~/.ssh/.',
  },
  {
    rule: 'read-ssh-key',
    pattern: /(?<prefix>^|\/)(?<key>id_rsa|id_ed25519|id_ecdsa|id_dsa)$/u,
    message: 'Refuse to read SSH private key files.',
  },
  {
    rule: 'read-private-key',
    pattern: /\.(?<ext>pem|key|p12|pfx)$/iu,
    message: 'Refuse to read private-key-shaped files.',
  },
  {
    rule: 'read-aws-credentials',
    pattern: /(?<prefix>^|\/)\.aws\/credentials$/u,
    message: 'Refuse to read ~/.aws/credentials.',
  },
  {
    rule: 'read-netrc',
    pattern: /(?<prefix>^|\/)\.netrc$/u,
    message: 'Refuse to read ~/.netrc (host credentials).',
  },
  {
    rule: 'read-secrets-file',
    pattern: /(?<prefix>^|\/)secrets?\.(?<ext>json|ya?ml|toml|env)$/iu,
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

const readProtect = (input: ReadInput): Decision => {
  const protection = classifyProtectedPath(input.file_path, 'read', PROTECTIONS);

  if (protection !== null) {
    if (protection.rule === 'read-secrets-file' && isScratchSecretsFile(input.file_path)) {
      return allow('read-protect');
    }

    return deny(protection.rule, protection.message);
  }

  return allow('read-protect');
};

export { readProtect };
