import path from 'node:path';

import type { ShellInvocation, ShellProgram } from '../lib/bash';
import type { ToolPolicy } from '../lib/config';
import { type Decision, allow, deny, merge, warn } from '../lib/decision';
import { type PackageManagerName, projectPackageManager } from '../lib/project-manager';

const hasShortFlag = (flags: readonly string[], expected: string): boolean =>
  flags.some(
    (flag) => flag.startsWith('-') && !flag.startsWith('--') && flag.slice(1).includes(expected),
  );

const hasCombinedShortFlag = (flags: readonly string[], expected: string): boolean =>
  flags.some(
    (flag) =>
      flag.startsWith('-') &&
      !flag.startsWith('--') &&
      flag.length > 2 &&
      flag.slice(1).includes(expected),
  );

const matches = (segment: ShellInvocation, policy: ToolPolicy): boolean => {
  if (!policy.executables.includes(segment.head)) {
    return false;
  }

  const commandArguments = segment.tokens.slice(1);
  const commandArgumentSet = new Set(commandArguments);

  if (
    !(policy.match?.argumentsIncludeAll ?? []).every((argument) => commandArgumentSet.has(argument))
  ) {
    return false;
  }

  if (
    !(policy.match?.argumentsStartWith ?? []).every(
      (argument, index) => commandArguments[index] === argument,
    )
  ) {
    return false;
  }

  if (
    !(policy.match?.shortFlagsIncludeAll ?? []).every((flag) => hasShortFlag(segment.flags, flag))
  ) {
    return false;
  }

  return (policy.match?.combinedShortFlagsIncludeAll ?? []).every((flag) =>
    hasCombinedShortFlag(segment.flags, flag),
  );
};

// A package-manager policy with no `unlessProject` yields to any project that
// declares a non-bun manager. `npm` and `npx` never need to be rewritten to
// `bun` inside an npm, pnpm, or yarn project.
const DEFAULT_UNLESS: readonly PackageManagerName[] = ['npm', 'pnpm', 'yarn'];

const PACKAGE_MANAGER_HEADS: ReadonlySet<string> = new Set(['npm', 'npx', 'pnpm', 'pnpx', 'yarn']);

// Npm subcommands with no bun equivalent, or that only read the registry or
// the config. `config:get`, `config:list`, `config:ls`, and `audit:signatures`
// name a subcommand and its first argument; `config set`, `edit`, and `delete`
// stay denied because `script-shell` and `registry` change what npm runs.
// `pack:remote` exempts only `npm pack <registry package spec>`; `pack` exempts
// every form.
const DEFAULT_NPM_EXEMPT_SUBCOMMANDS: readonly string[] = [
  'view',
  'info',
  'show',
  'search',
  'pack',
  'publish',
  'cache',
  'whoami',
  'login',
  'dist-tag',
  'owner',
  'token',
  'access',
  'config:get',
  'config:list',
  'config:ls',
  'audit:signatures',
];

// These flags redirect npm configuration, so the shipped exemptions ignore
// any command that sets them.
const REDIRECT_FLAGS: ReadonlySet<string> = new Set([
  '--registry',
  '--userconfig',
  '--globalconfig',
  '--prefix',
  '--cache',
]);

const REGISTRY_SPEC =
  /^(?:@[A-Za-z0-9_][A-Za-z0-9._~-]*\/)?[A-Za-z0-9_][A-Za-z0-9._~-]*(?:@[A-Za-z0-9._+-]+)?$/u;

const BUN_INFO_HINT =
  '`npm view` only reads the registry, so Tripwire allows it. `bun info <package>` gives the same data without npm.';

const DIRECTORY_FLAGS: ReadonlySet<string> = new Set(['--dir', '-C', '--prefix', '--cwd']);

const isDynamic = (value: string): boolean => /[$`*?]/u.test(value);

// Directory the command works in: a `--dir`, `-C`, `--prefix`, or `--cwd`
// option selects another project than the shell cwd. Null when unknown.
const projectDirectory = (segment: ShellInvocation): string | null => {
  if (segment.cwd === null || isDynamic(segment.cwd)) {
    return null;
  }

  const tokens = segment.tokens.slice(1);

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? '';
    const equals = token.indexOf('=');
    const flag = equals === -1 ? token : token.slice(0, equals);

    if (DIRECTORY_FLAGS.has(flag)) {
      const value = equals === -1 ? tokens[index + 1] : token.slice(equals + 1);

      if (value === undefined || value === '' || isDynamic(value)) {
        return null;
      }

      return path.resolve(segment.cwd, value);
    }
  }

  return segment.cwd;
};

const positionals = (segment: ShellInvocation): string[] => {
  const tokens = segment.tokens.slice(1);
  const out: string[] = [];

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? '';

    if (DIRECTORY_FLAGS.has(token)) {
      index += 1;
    } else if (!token.startsWith('-')) {
      out.push(token);
    }
  }

  return out;
};

const isRegistrySpec = (spec: string): boolean => REGISTRY_SPEC.test(spec);

const redirectsConfig = (segment: ShellInvocation): boolean =>
  segment.tokens.slice(1).some((token) => REDIRECT_FLAGS.has(token.split('=')[0] ?? ''));

const isExemptSubcommand = (
  segment: ShellInvocation,
  exempt: readonly string[],
  shipped: boolean,
): boolean => {
  const [subcommand, ...rest] = positionals(segment);

  if (subcommand === undefined || (shipped && redirectsConfig(segment))) {
    return false;
  }

  if (exempt.includes(subcommand)) {
    return true;
  }

  const [first] = rest;

  if (first !== undefined && exempt.includes(`${subcommand}:${first}`)) {
    return true;
  }

  return (
    exempt.includes(`${subcommand}:remote`) &&
    rest.length > 0 &&
    rest.every((spec) => isRegistrySpec(spec))
  );
};

const projectOverrides = (segment: ShellInvocation, policy: ToolPolicy): boolean => {
  const unless =
    policy.unlessProject ?? (PACKAGE_MANAGER_HEADS.has(segment.head) ? DEFAULT_UNLESS : []);

  if (unless.length === 0) {
    return false;
  }

  const directory = projectDirectory(segment);

  if (directory === null) {
    return false;
  }

  const manager = projectPackageManager(directory);

  return manager !== null && unless.includes(manager);
};

const exemptDecision = (segment: ShellInvocation, policy: ToolPolicy): Decision | null => {
  const shipped = policy.exemptSubcommands === undefined;

  const exempt =
    policy.exemptSubcommands ?? (segment.head === 'npm' ? DEFAULT_NPM_EXEMPT_SUBCOMMANDS : []);

  if (exempt.length === 0 || !isExemptSubcommand(segment, exempt, shipped)) {
    return null;
  }

  const [subcommand] = positionals(segment);

  return segment.head === 'npm' &&
    (subcommand === 'view' || subcommand === 'info' || subcommand === 'show')
    ? warn('consider-bun-info', BUN_INFO_HINT)
    : allow(policy.rule);
};

const toolPolicy = (program: ShellProgram, policies: readonly ToolPolicy[]): Decision => {
  const decisions: Decision[] = [];

  for (const segment of program.invocations) {
    for (const policy of policies) {
      if (matches(segment, policy)) {
        const exempt = exemptDecision(segment, policy);

        if (exempt !== null) {
          decisions.push(exempt);

          break;
        }

        if (!projectOverrides(segment, policy)) {
          decisions.push(
            policy.action === 'deny'
              ? deny(policy.rule, policy.message)
              : warn(policy.rule, policy.message),
          );

          break;
        }
      }
    }
  }

  return decisions.length === 0 ? allow('tool-policy') : merge(decisions);
};

export { toolPolicy };
