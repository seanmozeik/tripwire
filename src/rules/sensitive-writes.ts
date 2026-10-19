import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';

import type { ProtectedPathSpec } from './path-protect';

// Files that run code, redirect tools, or hold credentials the next time a shell, a Git command,
// a launcher, or mise starts. A write to one is a persistence or credential change. The Write
// tool, inline code, shell redirects, `tee`, and `cp`/`mv` all use this one list. Reads stay
// allowed: only write access consults it.

const escape = (text: string): string => text.replaceAll(/[$()*+.?[\\\]^{|}]/gu, String.raw`\$&`);

const homeDirectories = (): readonly string[] => {
  const homes = new Set<string>();
  const home = homedir();

  if (home.length > 1) {
    homes.add(home.replace(/\/+$/u, ''));

    try {
      homes.add(realpathSync(home));
    } catch {
      // The home directory may not exist in a test fixture.
    }
  }

  return [...homes];
};

interface Family {
  readonly rule: string;
  /** Regex source for the path below the home directory. */
  readonly below: string;
  readonly message: string;
}

const HOME_FAMILIES: readonly Family[] = [
  {
    rule: 'shell-startup-file',
    below: String.raw`\.(?:zshrc|zshenv|zprofile|zlogin|zlogout|bashrc|bash_profile|bash_login|bash_logout|profile)$`,
    message:
      'Shell startup files run in every new shell, so a write there persists code. Refuse. Show the proposed lines to the user and let them edit the file.',
  },
  {
    rule: 'tool-config-file',
    below: String.raw`\.(?:gitconfig|npmrc|netrc)$`,
    message:
      'This file sets hooks, registries, or credentials for every project. Refuse to write it directly. Show the proposed lines to the user, or use the owning tool when a policy allows it.',
  },
  {
    rule: 'credentials-dir',
    below: String.raw`\.(?:aws|gnupg)(?:/|$)`,
    message: 'Credential directory. Refuse to write into it.',
  },
  {
    rule: 'tool-config-dir',
    below: String.raw`\.config/(?:gh|mise|git)(?:/|$)`,
    message:
      'GitHub CLI, mise, and Git user configuration can run code or hold tokens. Refuse to write into it. Show the proposed change to the user.',
  },
  {
    rule: 'launch-agent',
    below: String.raw`Library/Launch(?:Agents|Daemons)(?:/|$)`,
    message: 'Launch agents and daemons start programs at login. Refuse to write one.',
  },
];

const ANYWHERE: readonly ProtectedPathSpec[] = [
  {
    rule: 'git-hook-config',
    pattern: /(?<prefix>^|\/)\.git\/(?:modules\/.+\/)?(?:hooks\/|config$)/u,
    message:
      'Git hooks and .git/config run commands on later Git operations. Refuse to write them. Use `git config` where the Git rules allow it, or ask the user to add the hook.',
  },
  {
    rule: 'mise-config',
    pattern: /(?<prefix>^|\/)\.?mise\.(?:local\.)?toml$/u,
    message:
      'mise configuration can run hooks and set environment on directory entry. Refuse to write it. Show the proposed change to the user.',
  },
  {
    rule: 'direnv-file',
    pattern: /(?<prefix>^|\/)\.envrc$/u,
    message: '.envrc runs shell code when direnv loads the directory. Refuse to write it.',
  },
  {
    rule: 'launch-agent',
    pattern: /^\/Library\/Launch(?:Agents|Daemons)(?:\/|$)/u,
    message: 'Launch agents and daemons start programs at login. Refuse to write one.',
  },
];

/** Write-protection specs for the current home directory. Names carry the caller's prefix. */
const sensitiveWriteSpecs = (rulePrefix: string): readonly ProtectedPathSpec[] => {
  const homes = homeDirectories();

  const anchored = homes.flatMap((home) =>
    HOME_FAMILIES.map((family): ProtectedPathSpec => ({
      rule: `${rulePrefix}${family.rule}`,
      pattern: new RegExp(`^${escape(home)}/${family.below}`, 'u'),
      message: family.message,
    })),
  );

  const anywhere = ANYWHERE.map((spec): ProtectedPathSpec => ({
    rule: `${rulePrefix}${spec.rule}`,
    pattern: spec.pattern,
    message: spec.message,
  }));

  return [...anchored, ...anywhere];
};

export { homeDirectories, sensitiveWriteSpecs };
