import { deny, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { classifyProtectedPath, pathProtect, type ProtectedPathSpec } from './path-protect';
import { sensitiveWriteSpecs } from './sensitive-writes';
import { inTempRoots } from './write-scope';
import { belowHazard, EMPTY_LINKS, throughAliases, type LinkContext } from './write/link-context';

const PROTECTED_TARGET_RE: readonly ProtectedPathSpec[] = [
  {
    rule: 'redirect-env',
    pattern: /(?<prefix>^|\/)\.env(?<ext>\.[^/]+)?$/iu,
    message:
      'Refusing to write into a .env file via shell redirect / tee / cp / mv. .env files hold secrets — never overwrite from a tool call.',
  },
  {
    rule: 'redirect-dev-vars',
    pattern: /(?<prefix>^|\/)\.dev\.vars(?<ext>\.[^/]+)?$/iu,
    message: 'Refusing to write into .dev.vars (Cloudflare/Wrangler secrets).',
  },
  {
    rule: 'redirect-ssh',
    pattern: /(?<prefix>^|\/)\.ssh(?:\/|$)/iu,
    message: 'Refusing to write into ~/.ssh/ via shell.',
  },
  {
    rule: 'redirect-key',
    pattern: /\.(?<ext>pem|key|p12|pfx)$/iu,
    message: 'Refusing to overwrite a private-key-shaped file via shell.',
  },
  {
    rule: 'redirect-aws-credentials',
    pattern: /(?<prefix>^|\/)\.aws\/credentials$/iu,
    message: 'Refusing to write into ~/.aws/credentials via shell.',
  },
  {
    rule: 'redirect-netrc',
    pattern: /(?<prefix>^|\/)\.netrc$/iu,
    message: 'Refusing to write into ~/.netrc via shell.',
  },
  {
    rule: 'redirect-block-device',
    pattern: /^\/dev\/(?<type>sd|disk|nvme|rdisk|mem|kmem|md|loop|vn|dm)/iu,
    message: 'Redirecting into a raw block device wipes the disk. Refuse.',
  },
];

const checkResolvedWritePath = (target: string, untrustedTemp: boolean): Decision | null => {
  const protection = classifyProtectedPath(target, 'write', [
    ...PROTECTED_TARGET_RE,
    ...sensitiveWriteSpecs('redirect-'),
  ]);

  if (protection !== null) {
    return deny(protection.rule, protection.message);
  }

  // The shared write set also covers names that only the Write and Edit tools listed before.
  // Scratch files in a temporary tree keep the shell's narrower list, as before. A path below a
  // directory that took in an archive or a link is not known to stay in the temporary tree.
  if (!untrustedTemp && inTempRoots(resolvePhysicalPath(target, null) ?? target)) {
    return null;
  }

  const shared = pathProtect({ file_path: target, content: '' });

  return shared.kind === 'allow' ? null : shared;
};

// `links` carries the links and unknown-content copies that earlier commands of the program make.
const checkShellWritePath = (target: string, links: LinkContext = EMPTY_LINKS): Decision | null => {
  const untrusted = belowHazard(target, links);

  for (const candidate of [target, ...throughAliases(target, links, ['link'])]) {
    const decision = checkResolvedWritePath(candidate, untrusted);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

export { checkShellWritePath };
