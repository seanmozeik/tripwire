import { miseStartupSafe } from '../mise/startup';
import { miseTrustIsSafe } from '../mise/trust';
import { resolveDirectory } from './cwd';
import type { ExecutionContext, ExecutionHost } from './execution-types';
import { joinStartup, UNKNOWN_STARTUP } from './startup';
import type { ShellInvocation } from './types';
import { cloneEnvironment, type Environment } from './values';

type StartupResult = { readonly safe: true } | { readonly safe: false; readonly reason: string };

interface WrapperArguments {
  readonly operands: string[];
  readonly options: { readonly name: string; readonly value: string }[];
}

interface WrapperSpec {
  readonly extraDelimiters?: readonly string[];
  readonly flagBundle?: RegExp;
  readonly cwdOptions?: readonly string[];
  readonly cwdOperand?: number;
  readonly subcommands: readonly string[];
  readonly ordinarySubcommands?: readonly string[];
  readonly values?: readonly string[];
  readonly flags?: readonly string[];
  readonly operands?: number;
  readonly delimiter?: boolean;
  readonly startup?: boolean;
  readonly checkStartup?: (
    invocation: ShellInvocation,
    environment: Environment,
    args: WrapperArguments,
  ) => StartupResult;
  readonly shell?: boolean;
  /** The wrapper may run without a command, as `ssh-agent -s` does. */
  readonly commandOptional?: boolean;
  /** Options whose value is data that no program runs, so a computed value passes. */
  readonly dataValues?: readonly string[];
}

const specs: Readonly<Record<string, WrapperSpec>> = {
  corepack: { subcommands: [] },
  coreutils: { subcommands: [], ordinarySubcommands: ['--version', '--help', '--list', '-V'] },
  dotenvx: {
    subcommands: ['run'],
    // These write or move encrypted values and keys. `get`, `decrypt` and `keypair` print secrets.
    ordinarySubcommands: [
      'set',
      'encrypt',
      'native',
      'ls',
      'help',
      '--help',
      '-h',
      '--version',
      '-V',
    ],
    values: ['-f', '--env-file', '-fk', '--env-keys-file', '--env', '-e'],
    flags: ['--overload', '-o', '--strict', '--quiet', '-q', '--verbose', '--debug'],
    delimiter: true,
    startup: true,
  },
  'ssh-agent': {
    subcommands: [],
    values: ['-a', '-E', '-P', '-t', '-O'],
    flags: ['-c', '-s', '-d', '-D', '-x', '-k', '-u', '-v'],
    commandOptional: true,
    startup: true,
  },
  busybox: { subcommands: [] },
  toybox: { subcommands: [] },
  uvx: {
    subcommands: [],
    values: ['--from', '--python', '--with'],
    flags: ['--offline', '--no-cache'],
    startup: true,
  },
  mise: {
    subcommands: ['exec', 'x'],
    ordinarySubcommands: ['which', 'where', 'ls', 'list', '--version', '-V', '--help', '-h'],
    values: ['-C', '--cd', '-j', '--jobs', '-E', '--env'],
    flags: [
      '-q',
      '--quiet',
      '-v',
      '-vv',
      '--verbose',
      '-y',
      '--yes',
      '--raw',
      '--locked',
      '--silent',
    ],
    cwdOptions: ['-C', '--cd'],
    delimiter: true,
    checkStartup: miseStartupSafe,
  },
  direnv: { subcommands: ['exec'], operands: 1, cwdOperand: 0, startup: true },
  dotenv: {
    subcommands: [],
    values: ['-e', '--env', '-v', '--variable'],
    flags: ['-o', '--override'],
    startup: true,
  },
  op: { subcommands: ['run'], values: ['--env-file'], flags: ['--no-masking'], startup: true },
  doppler: { subcommands: ['run'], values: ['--project', '--config', '--token'], startup: true },
  infisical: { subcommands: ['run'], values: ['--env', '--path', '--projectId'], startup: true },
  'aws-vault': {
    subcommands: ['exec'],
    operands: 1,
    values: ['--duration'],
    flags: ['--no-session'],
    startup: true,
  },
  nix: {
    extraDelimiters: ['-c', '--command'],
    subcommands: ['develop'],
    delimiter: true,
    startup: true,
  },
  'nix-shell': {
    extraDelimiters: ['--run', '--command'],
    subcommands: [],
    delimiter: true,
    startup: true,
    shell: true,
  },
  devbox: { subcommands: ['run'], startup: true },
  pixi: { subcommands: ['run'], values: ['-e', '--environment', '--manifest-path'], startup: true },
  pdm: { subcommands: ['run'], startup: true },
  hatch: { subcommands: ['run'], startup: true },
  conda: {
    subcommands: ['run'],
    values: ['-n', '--name', '-p', '--prefix', '--cwd'],
    cwdOptions: ['--cwd'],
    flags: ['--no-capture-output', '--live-stream'],
    startup: true,
  },
  fnm: { subcommands: ['exec'], values: ['--using'], startup: true },
  asdf: { subcommands: ['exec'] },
  nvm: { subcommands: ['exec'], operands: 1, flags: ['--silent'] },
  rbenv: { subcommands: ['exec'] },
  pyenv: { subcommands: ['exec'] },
  volta: { subcommands: ['run'], values: ['--node', '--npm', '--yarn', '--pnpm'] },
  // `-w pid` and `-t seconds` only wait. Without a command, caffeinate waits and runs nothing.
  caffeinate: {
    flagBundle: /^-[dimsu]+$/u,
    subcommands: [],
    flags: ['-i', '-d', '-m', '-s', '-u'],
    values: ['-t', '-w'],
    dataValues: ['-t', '-w'],
    commandOptional: true,
  },
};

interface WrapperCursor {
  index: number;
  readonly args: WrapperArguments;
  subcommand: boolean;
  operands: number;
  readonly environment: Environment;
}

const optionValue = (
  invocation: ShellInvocation,
  cursor: WrapperCursor,
  spec: WrapperSpec,
): boolean => {
  const word = invocation.words[cursor.index];

  if (word === undefined) {
    return false;
  }

  const [flag] = word.value.split('=');

  const target = word.value.includes('=')
    ? { ...word, value: word.value.slice(word.value.indexOf('=') + 1) }
    : invocation.words[cursor.index + 1];

  if (
    target === undefined ||
    (target.kind !== 'literal' && spec.dataValues?.includes(flag ?? '') !== true)
  ) {
    return false;
  }

  cursor.args.options.push({ name: flag ?? '', value: target.value });

  if (spec.cwdOptions?.includes(flag ?? '') === true) {
    cursor.environment.cwd = resolveDirectory(
      target,
      cursor.environment.cwd,
      cursor.environment.createdDirectories,
    );
  }

  if (!word.value.includes('=')) {
    cursor.index += 1;
  }

  return true;
};

// A word such as `mise ls` or `coreutils --version` that runs no inner command.
const isOrdinaryWord = (
  spec: WrapperSpec,
  cursor: WrapperCursor,
  ordinary: ReadonlySet<string>,
  value: string,
): boolean => (!cursor.subcommand || spec.subcommands.length === 0) && ordinary.has(value);

// The words ran out before a command appeared.
const exhausted = (spec: WrapperSpec): 'ordinary-command' | null =>
  spec.commandOptional === true ? 'ordinary-command' : null;

const wrapperCommand = (
  invocation: ShellInvocation,
  spec: WrapperSpec,
  environment: Environment,
  args: WrapperArguments,
): number | 'ordinary-command' | null => {
  const cursor: WrapperCursor = {
    index: 1,
    args,
    subcommand: spec.subcommands.length === 0,
    operands: spec.operands ?? 0,
    environment,
  };

  const subcommands = new Set(spec.subcommands);
  const ordinarySubcommands = new Set(spec.ordinarySubcommands);
  const values = new Set(spec.values);
  const flags = new Set(spec.flags);
  const delimiters = new Set(['--', ...(spec.extraDelimiters ?? [])]);

  for (; cursor.index < invocation.words.length; cursor.index += 1) {
    const word = invocation.words[cursor.index];

    if (word?.kind !== 'literal') {
      return null;
    }

    const { value } = word;

    if (isOrdinaryWord(spec, cursor, ordinarySubcommands, value)) {
      return 'ordinary-command';
    }

    if (!cursor.subcommand && subcommands.has(value)) {
      cursor.subcommand = true;
    } else if (cursor.subcommand && delimiters.has(value)) {
      return cursor.operands === 0 ? cursor.index + 1 : null;
    } else if (values.has(value.split('=')[0] ?? '')) {
      if (!optionValue(invocation, cursor, spec)) {
        return null;
      }
    } else if (flags.has(value) || spec.flagBundle?.test(value) === true) {
      // Known flags have no argument.
    } else {
      const result = wrapperOperand(spec, cursor, word);

      if (result !== undefined) {
        return result;
      }
    }
  }

  return exhausted(spec);
};

const wrapperOperand = (
  spec: WrapperSpec,
  cursor: WrapperCursor,
  word: ShellInvocation['words'][number],
): number | null | undefined => {
  if (word.value.startsWith('-') || !cursor.subcommand) {
    return null;
  }

  cursor.args.operands.push(word.value);

  if (cursor.operands > 0) {
    if (spec.cwdOperand === (spec.operands ?? 0) - cursor.operands) {
      cursor.environment.cwd = resolveDirectory(
        word,
        cursor.environment.cwd,
        cursor.environment.createdDirectories,
      );
    }

    cursor.operands -= 1;

    return undefined;
  }

  return spec.delimiter === true ? undefined : cursor.index;
};

const inspectToolWrapper = (
  invocation: ShellInvocation,
  environment: Environment,
  context: ExecutionContext,
  host: ExecutionHost,
): boolean => {
  const spec = Object.hasOwn(specs, invocation.head) ? specs[invocation.head] : undefined;

  if (spec === undefined) {
    return false;
  }

  if (miseTrustIsSafe(invocation, environment.cwd)) {
    return false;
  }

  const child = cloneEnvironment(environment);

  if (spec.startup === true) {
    child.startup = joinStartup(child.startup, { kind: 'unverified', reason: UNKNOWN_STARTUP });
    child.bindings.delete('HOME');
  }

  const args: WrapperArguments = { operands: [], options: [] };
  const index = wrapperCommand(invocation, spec, child, args);

  if (index === 'ordinary-command') {
    return false;
  }

  if (index !== null && spec.checkStartup !== undefined) {
    const result = spec.checkStartup(invocation, child, args);
    child.startup = joinStartup(
      child.startup,
      result.safe
        ? { kind: 'checked' }
        : {
            kind: 'unverified',
            reason: `${invocation.head} exec startup blocked: ${result.reason}`,
          },
    );

    if (!result.safe) {
      child.bindings.delete('HOME');
    }
  }

  if (index === null || invocation.words[index] === undefined) {
    host.addDiagnostic(
      'dynamic-shell-source',
      `Cannot resolve ${invocation.head} wrapper options and command. Use a supported explicit command form.`,
      invocation.range,
    );
  } else if (spec.shell === true && invocation.words.length !== index + 1) {
    host.addDiagnostic(
      'dynamic-shell-source',
      'Shell wrapper has uninspected trailing options. Use one literal shell program.',
      invocation.range,
    );
  } else if (spec.shell === true) {
    host.inspectShellSource(invocation.words[index], child, context);
  } else {
    host.emitSynthetic(invocation.words.slice(index), invocation, child, context);
  }

  return true;
};

export { inspectToolWrapper };

export type { StartupResult, WrapperArguments };
