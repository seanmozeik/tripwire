import { resolveShellPath } from '../lib/bash/cwd';
import { SEGMENT_PLACEHOLDER } from '../lib/bash/values';
import { deny, type Decision } from '../lib/decision';
import { classifyProtectedPath, type ProtectedPathSpec } from './path-protect';
import { sensitiveWriteSpecs } from './sensitive-writes';

const PROTECTED_TARGET_RE: readonly ProtectedPathSpec[] = [
  {
    rule: 'redirect-env',
    pattern: /(?<prefix>^|\/)\.env(?<ext>\.[^/]+)?$/u,
    message:
      'Refusing to write into a .env file via shell redirect / tee / cp / mv. .env files hold secrets — never overwrite from a tool call.',
  },
  {
    rule: 'redirect-dev-vars',
    pattern: /(?<prefix>^|\/)\.dev\.vars(?<ext>\.[^/]+)?$/u,
    message: 'Refusing to write into .dev.vars (Cloudflare/Wrangler secrets).',
  },
  {
    rule: 'redirect-ssh',
    pattern: /(?<prefix>^|\/)\.ssh(?:\/|$)/u,
    message: 'Refusing to write into ~/.ssh/ via shell.',
  },
  {
    rule: 'redirect-key',
    pattern: /\.(?<ext>pem|key|p12|pfx)$/iu,
    message: 'Refusing to overwrite a private-key-shaped file via shell.',
  },
  {
    rule: 'redirect-aws-credentials',
    pattern: /(?<prefix>^|\/)\.aws\/credentials$/u,
    message: 'Refusing to write into ~/.aws/credentials via shell.',
  },
  {
    rule: 'redirect-netrc',
    pattern: /(?<prefix>^|\/)\.netrc$/u,
    message: 'Refusing to write into ~/.netrc via shell.',
  },
  {
    rule: 'redirect-block-device',
    pattern: /^\/dev\/(?<type>sd|disk|nvme|rdisk)/iu,
    message: 'Redirecting into a raw block device wipes the disk. Refuse.',
  },
];

const checkShellWritePath = (target: string): Decision | null => {
  const protection = classifyProtectedPath(target, 'write', [
    ...PROTECTED_TARGET_RE,
    ...sensitiveWriteSpecs('redirect-'),
  ]);

  if (protection !== null) {
    return deny(protection.rule, protection.message);
  }

  return null;
};

// Protected names that a guessed path segment could spell. A segment is one path component, so
// the only way it matters is by completing a protected component.
const EXACT_NAMES = ['.env', '.dev.vars', '.ssh', '.netrc', 'credentials'] as const;
const KEY_SUFFIXES = ['.pem', '.key', '.p12', '.pfx'] as const;
const ENV_FAMILY = ['.env', '.dev.vars'] as const;
// A diff or log named after a file is output, not a secret, even when the file is `.env`.
const OUTPUT_SUFFIXES = ['.diff', '.patch', '.log', '.txt', '.md', '.json', '.out', '.csv', '.bak'];

const segmentCandidates = (before: string, after: string): string[] => {
  const candidates = new Set(['x']);

  for (const name of EXACT_NAMES) {
    if (
      name.startsWith(before) &&
      name.endsWith(after) &&
      name.length >= before.length + after.length
    ) {
      candidates.add(name.slice(before.length, name.length - after.length));
    }
  }

  for (const suffix of KEY_SUFFIXES) {
    if (after.endsWith(suffix)) {
      candidates.add('x');
    } else if (suffix.endsWith(after)) {
      candidates.add(`x${suffix.slice(0, suffix.length - after.length)}`);
    }
  }

  if (!OUTPUT_SUFFIXES.some((suffix) => after.endsWith(suffix))) {
    for (const name of ENV_FAMILY) {
      if (name.startsWith(before)) {
        candidates.add(name.slice(before.length));
      }
    }
  }

  return [...candidates];
};

const unresolvedWriteTarget = (): Decision =>
  deny(
    'redirect-dynamic-target',
    'Redirect or write target is unresolved. Use a literal absolute path or a known working directory.',
  );

// Check the path with one placeholder filled by each candidate and every other placeholder by `x`.
const checkTemplateOccurrence = (
  parts: readonly string[],
  ordinal: number,
  cwd: string | null,
): Decision | null => {
  const marked = parts
    .map((part, index) =>
      index === 0 ? part : `${index - 1 === ordinal ? SEGMENT_PLACEHOLDER : 'x'}${part}`,
    )
    .join('');

  const index = marked.indexOf(SEGMENT_PLACEHOLDER);
  const nextSlash = marked.indexOf('/', index);
  const before = marked.slice(marked.lastIndexOf('/', index) + 1, index);
  const after = marked.slice(index + 1, nextSlash === -1 ? marked.length : nextSlash);

  for (const candidate of segmentCandidates(before, after)) {
    const target = resolveShellPath(
      marked.replace(SEGMENT_PLACEHOLDER, () => candidate),
      cwd,
    );

    const decision = target === null ? unresolvedWriteTarget() : checkShellWritePath(target);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

// A template has path text with SEGMENT_PLACEHOLDER where a guessed single segment goes. Check the
// path under every segment that could complete a protected name.
const checkShellWriteTemplate = (template: string, cwd: string | null): Decision | null => {
  const parts = template.split(SEGMENT_PLACEHOLDER);

  for (let ordinal = 0; ordinal < parts.length - 1; ordinal += 1) {
    const decision = checkTemplateOccurrence(parts, ordinal, cwd);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

export { checkShellWritePath, checkShellWriteTemplate };
