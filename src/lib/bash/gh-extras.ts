import { homedir, tmpdir } from 'node:os';

import { resolvePhysicalPath } from '../path-physical';
import { TEMPORARY_ROOTS } from './tmpdir';
import type { ShellInvocation } from './types';

interface GhRefusal {
  readonly rule: string;
  readonly message: string;
}

// `gh` reads credentials from its own store and from `GH_*` variables, and it
// writes downloads and clones to paths the caller names. These checks cover the
// ways a `gh` call can print a credential, send one to another host, or write
// outside the project.

const CREDENTIAL_VARIABLES: ReadonlySet<string> = new Set([
  'GH_TOKEN',
  'GITHUB_TOKEN',
  'GH_ENTERPRISE_TOKEN',
  'GITHUB_ENTERPRISE_TOKEN',
]);

const PROGRAM_VARIABLES: ReadonlySet<string> = new Set([
  'GH_PAGER',
  'GH_EDITOR',
  'GH_BROWSER',
  'GH_CONFIG_DIR',
]);

const DEFAULT_HOST = 'github.com';

const environmentRefusal = (seg: ShellInvocation): GhRefusal | null => {
  for (const [name, word] of seg.bindings) {
    if (word.inherited !== true && CREDENTIAL_VARIABLES.has(name)) {
      return {
        rule: 'gh-credential-variable',
        message: `\`${name}\` hands \`gh\` a credential from the command line, which leaves the secret in shell history and can send it to another host. Use the credentials \`gh\` already has.`,
      };
    }

    if (word.inherited !== true && PROGRAM_VARIABLES.has(name)) {
      return {
        rule: 'gh-program-variable',
        message: `\`${name}\` names a program or directory that \`gh\` runs or reads. Remove it from the command.`,
      };
    }

    if (word.inherited !== true && name === 'GH_HOST' && word.value !== DEFAULT_HOST) {
      return {
        rule: 'gh-foreign-host',
        message: `\`GH_HOST=${word.kind === 'literal' ? word.value : '<computed>'}\` points \`gh\` at another host, which receives the request and any credential. Only \`github.com\` is allowed.`,
      };
    }
  }

  return null;
};

const FLAG_VALUE_WORDS = 1;

// The value of a flag spelled `-D x`, `-Dx`, `-D=x`, `--dir x`, or `--dir=x`.
const flagValues = (
  tokens: readonly string[],
  short: string,
  long: string,
): readonly (string | null)[] => {
  const values: (string | null)[] = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? '';

    if (token === '--') {
      break;
    }

    if (token === `-${short}` || token === `--${long}`) {
      values.push(tokens[index + FLAG_VALUE_WORDS] ?? null);
      index += FLAG_VALUE_WORDS;
    } else if (token.startsWith(`--${long}=`)) {
      values.push(token.slice(long.length + 3));
    } else if (token.startsWith(`-${short}`) && !token.startsWith('--')) {
      values.push(token.slice(token[2] === '=' ? 3 : 2));
    }
  }

  return values;
};

const within = (root: string, candidate: string): boolean =>
  candidate === root || candidate.startsWith(root === '/' ? '/' : `${root}/`);

const scratchRoots = (): readonly string[] =>
  [...TEMPORARY_ROOTS, tmpdir()].flatMap((root) => [root, resolvePhysicalPath(root, null) ?? root]);

// A destination is in scope under the project directory (the working
// directory, unless that is the home directory or above) or a temporary root.
const inScope = (seg: ShellInvocation, target: string): boolean => {
  const physical = resolvePhysicalPath(target, seg.cwd);

  if (physical === null) {
    return false;
  }

  if (scratchRoots().some((root) => within(root, physical))) {
    return true;
  }

  const project = seg.cwd === null ? null : resolvePhysicalPath(seg.cwd, null);
  const home = seg.home ?? homedir();
  const physicalHome = resolvePhysicalPath(home, null) ?? home;

  return (
    project !== null &&
    ![home, physicalHome].some((candidate) => within(project, candidate)) &&
    within(project, physical)
  );
};

const destinationRefusal = (seg: ShellInvocation, values: readonly (string | null)[]): boolean =>
  values.some((value) => value === null || value === '' || !inScope(seg, value));

const REPO_DESTINATION =
  'must write inside the project directory or a temporary directory. Give a relative directory or a path under the temporary directory.';

const downloadRefusal = (seg: ShellInvocation, group: string, sub: string): GhRefusal | null => {
  const tokens = seg.tokens.slice(3);
  const directories = flagValues(tokens, 'D', 'dir');
  const outputs = group === 'release' ? flagValues(tokens, 'O', 'output') : [];
  const files = outputs.filter((value) => value !== '-');

  if (destinationRefusal(seg, [...directories, ...files])) {
    return {
      rule: 'gh-download-destination',
      message: `\`gh ${group} ${sub}\` ${REPO_DESTINATION}`,
    };
  }

  return null;
};

const cloneRefusal = (seg: ShellInvocation, group: string): GhRefusal | null => {
  const tokens = seg.tokens.slice(3);
  const separator = tokens.indexOf('--');

  if (separator !== -1 && separator < tokens.length - 1) {
    return {
      rule: 'gh-clone-git-flags',
      message: `\`gh ${group} clone\` passes the words after \`--\` to \`git clone\`, where \`--upload-pack\` and \`--config\` run programs. Remove them.`,
    };
  }

  const operands = (separator === -1 ? tokens : tokens.slice(0, separator)).filter(
    (token) => !token.startsWith('-'),
  );

  const [, destination] = operands;

  return destination !== undefined && !inScope(seg, destination)
    ? { rule: 'gh-clone-destination', message: `\`gh ${group} clone\` ${REPO_DESTINATION}` }
    : null;
};

const SHOW_TOKEN = /^(?:--show-token|-[a-zA-Z]*t[a-zA-Z]*)$/u;

const authStatusRefusal = (seg: ShellInvocation): GhRefusal | null =>
  seg.tokens.slice(3).some((token) => SHOW_TOKEN.test(token))
    ? {
        rule: 'gh-auth-token',
        message:
          '`gh auth status --show-token` prints the stored credential. Use `gh auth status` without `-t`.',
      }
    : null;

/** Refusals for `gh` environment variables and file or credential options. */
const ghExtraRefusal = (seg: ShellInvocation, group: string): GhRefusal | null => {
  const environment = environmentRefusal(seg);

  if (environment !== null) {
    return environment;
  }

  const sub = seg.tokens.at(2) ?? '';

  if (group === 'auth' && sub === 'status') {
    return authStatusRefusal(seg);
  }

  if ((group === 'run' || group === 'release') && sub === 'download') {
    return downloadRefusal(seg, group, sub);
  }

  if ((group === 'repo' || group === 'gist') && sub === 'clone') {
    return cloneRefusal(seg, group);
  }

  return null;
};

export type { GhRefusal };

export { ghExtraRefusal };
