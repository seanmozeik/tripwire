import path from 'node:path';

import type { ShellInvocation, ShellProgram } from '../lib/bash';
import type { ToolPolicy } from '../lib/config';
import { type Decision, allow, deny, merge, warn } from '../lib/decision';
import { projectPackageManager } from '../lib/project-manager';

const hasShortFlag = (flags: readonly string[], expected: string): boolean =>
  flags.some(
    (flag) => flag.startsWith('-') && !flag.startsWith('--') && flag.slice(1).includes(expected),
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

  return (policy.match?.shortFlagsIncludeAll ?? []).every((flag) =>
    hasShortFlag(segment.flags, flag),
  );
};

const PACKAGE_MANAGER_HEADS: ReadonlySet<string> = new Set(['npm', 'npx', 'pnpm', 'yarn']);

// A package-manager policy yields to a project that declares one of these.
const DEFAULT_UNLESS_PROJECT: readonly string[] = ['npm', 'pnpm', 'yarn'];

// Registry and configuration reads that never need bun. `pack:remote` only
// exempts `npm pack <registry spec>`; packing the working directory still
// applies the policy.
const DEFAULT_NPM_EXEMPT_SUBCOMMANDS: readonly string[] = [
  'view',
  'info',
  'pack:remote',
  'config',
  'ping',
  'whoami',
];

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

const isRegistrySpec = (spec: string): boolean =>
  spec !== '' && !/^(?:[./~]|file:)/u.test(spec) && !isDynamic(spec);

const isExemptSubcommand = (segment: ShellInvocation, exempt: readonly string[]): boolean => {
  const [subcommand, ...rest] = positionals(segment);

  if (subcommand === undefined) {
    return false;
  }

  if (exempt.includes(subcommand)) {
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
    policy.unlessProject ?? (PACKAGE_MANAGER_HEADS.has(segment.head) ? DEFAULT_UNLESS_PROJECT : []);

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
  const exempt =
    policy.exemptSubcommands ?? (segment.head === 'npm' ? DEFAULT_NPM_EXEMPT_SUBCOMMANDS : []);

  if (exempt.length === 0 || !isExemptSubcommand(segment, exempt)) {
    return null;
  }

  const [subcommand] = positionals(segment);

  return segment.head === 'npm' && (subcommand === 'view' || subcommand === 'info')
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
