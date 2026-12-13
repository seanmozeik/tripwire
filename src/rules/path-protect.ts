import { homedir } from 'node:os';
import path from 'node:path';

import { type Decision, allow, deny } from '../lib/decision';
import type { EditInput, WriteInput } from '../lib/event';
import type { PathOnlyTarget } from '../lib/file-write-targets';
import { resolveReadPath, resolveWritePath } from '../lib/path-resolution';
import { homeDirectories, sensitiveWriteSpecs } from './sensitive-writes';

interface ProtectedPathSpec {
  readonly pattern: RegExp;
  readonly rule: string;
  readonly message: string;
}

type PathAccess = 'read' | 'write';

const protections: readonly ProtectedPathSpec[] = [
  {
    pattern: /(?<prefix>^|\/)\.env(?<ext>\.[^/]+)?$/u,
    rule: 'env-file',
    message:
      '.env files hold secrets that should never be sent to the model. Refuse to write or edit. If an example is needed, create .env.example with redacted placeholders.',
  },
  {
    pattern: /(?<prefix>^|\/)\.dev\.vars(?<ext>\.[^/]+)?$/u,
    rule: 'dev-vars',
    message: '.dev.vars holds Cloudflare/Wrangler secrets. Do not modify.',
  },
  {
    pattern: /(?<prefix>^|\/)\.ssh(?:\/|$)/u,
    rule: 'ssh-dir',
    message: 'Never write into ~/.ssh/. Refuse.',
  },
  {
    pattern: /(?<prefix>^|\/)(?<key>id_rsa|id_ed25519|id_ecdsa|id_dsa)(?<pub>\.pub)?$/u,
    rule: 'ssh-key',
    message: 'SSH key file. Refuse.',
  },
  {
    pattern: /\.(?<ext>pem|key|p12|pfx)$/iu,
    rule: 'private-key',
    message:
      'Private key file. Refuse to overwrite. If generating a new key, use a different filename and let the user review.',
  },
  {
    pattern: /(?<prefix>^|\/)secrets?\.(?<ext>json|ya?ml|toml|env)$/iu,
    rule: 'secrets-file',
    message: 'Secrets file. Refuse.',
  },
  {
    pattern: /(?<prefix>^|\/)\.aws\/credentials$/u,
    rule: 'aws-credentials',
    message: 'AWS credentials file. Refuse.',
  },
  {
    pattern: /(?<prefix>^|\/)\.netrc$/u,
    rule: 'netrc',
    message: '.netrc holds host credentials. Refuse.',
  },
];

// The default file systems on macOS and Windows ignore case, so `.ENV` and
// `.Env` name the same file as `.env`. Every protected pattern is matched
// without case.
const caseInsensitive = new WeakMap<RegExp, RegExp>();

const withoutCase = (pattern: RegExp): RegExp => {
  if (pattern.flags.includes('i')) {
    return pattern;
  }

  const cached = caseInsensitive.get(pattern);

  if (cached !== undefined) {
    return cached;
  }

  const rebuilt = new RegExp(pattern.source, `${pattern.flags}i`);
  caseInsensitive.set(pattern, rebuilt);

  return rebuilt;
};

// A host can pass `~/file` without expanding it. Check the home-relative path
// as well as the literal one.
const expandTilde = (submittedPath: string): string =>
  submittedPath === '~' || submittedPath.startsWith('~/')
    ? path.join(homedir(), submittedPath.slice(1))
    : submittedPath;

const pathCandidates = (submittedPath: string, access: PathAccess): readonly string[] => {
  const expanded = expandTilde(submittedPath);
  const absolutePath = path.resolve(expanded);

  const resolvedPath =
    access === 'write' ? resolveWritePath(absolutePath) : resolveReadPath(absolutePath);

  const candidates =
    submittedPath === absolutePath ? [absolutePath] : [submittedPath, absolutePath];

  if (resolvedPath !== null && !candidates.includes(resolvedPath)) {
    candidates.push(resolvedPath);
  }

  // A Read event can contain a literal leading tilde. Check the unexpanded
  // filesystem spelling too, including a symlink in the literal "~" directory.
  if (access === 'read' && expanded !== submittedPath) {
    const literal = path.resolve(submittedPath);
    const resolved = resolveReadPath(literal);
    candidates.push(literal);

    if (resolved !== null) {
      candidates.push(resolved);
    }
  }

  return candidates;
};

const matchProtectedPath = <Spec extends ProtectedPathSpec>(
  candidates: readonly string[],
  specs: readonly Spec[],
): Spec | null => {
  for (const candidate of candidates) {
    for (const spec of specs) {
      if (withoutCase(spec.pattern).test(candidate)) {
        return spec;
      }
    }
  }

  return null;
};

const classifyProtectedPath = (
  submittedPath: string,
  access: PathAccess,
  specs: readonly ProtectedPathSpec[],
): ProtectedPathSpec | null => matchProtectedPath(pathCandidates(submittedPath, access), specs);

interface PathProtectOptions {
  /** The Write and Edit tools may change project-level mise and direnv files. */
  readonly projectConfigEditable?: boolean;
}

const PROJECT_CONFIG_RULES: ReadonlySet<string> = new Set(['mise-config', 'direnv-file']);

const isProjectLevel = (filePath: string): boolean => {
  const directory = path.dirname(path.resolve(filePath));

  return !homeDirectories().includes(directory);
};

const pathProtect = (
  input: EditInput | WriteInput | PathOnlyTarget,
  options: PathProtectOptions = {},
): Decision => {
  const specs = [...protections, ...sensitiveWriteSpecs('')];
  const protection = classifyProtectedPath(input.file_path, 'write', specs);

  if (
    protection !== null &&
    options.projectConfigEditable === true &&
    PROJECT_CONFIG_RULES.has(protection.rule) &&
    isProjectLevel(input.file_path)
  ) {
    const remaining = classifyProtectedPath(
      input.file_path,
      'write',
      specs.filter((spec) => !PROJECT_CONFIG_RULES.has(spec.rule)),
    );

    return remaining === null ? allow('path-protect') : deny(remaining.rule, remaining.message);
  }

  if (protection !== null) {
    return deny(protection.rule, protection.message);
  }

  return allow('path-protect');
};

export type { PathAccess, ProtectedPathSpec };

export { classifyProtectedPath, matchProtectedPath, pathCandidates, pathProtect };

export { resolveWritePath } from '../lib/path-resolution';
