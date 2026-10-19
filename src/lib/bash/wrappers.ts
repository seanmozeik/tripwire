import { parseEnvCommand } from './env-command';
import { parsePrefixOptions, parseShellArguments, type PrefixOptions } from './shell-options';
import type { ShellInvocation, ShellWord } from './types';

// Shell options stop at the first operand. A script operand means file execution.
const hasScriptOperand = (invocation: Pick<ShellInvocation, 'words'>): boolean =>
  parseShellArguments(invocation.words).kind === 'script';

const SHELL_WRAPPER_HEADS: ReadonlySet<string> = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'ksh',
  'ash',
  'fish',
  'csh',
  'tcsh',
  'elvish',
  'xonsh',
  'nu',
  'nushell',
]);

const HEAD_RENAMING_HEADS: ReadonlySet<string> = new Set([
  'command',
  'builtin',
  'exec',
  'env',
  'time',
  'nohup',
  'setsid',
  'nice',
  'ionice',
  'chronic',
  'stdbuf',
  'unbuffer',
  'taskset',
  'sudo',
  'doas',
  'xargs',
  'watch',
  'arch',
  'xcrun',
  'pkexec',
  'sandbox-exec',
  'unshare',
  'nsenter',
  'gtime',
  'gnice',
  'gstdbuf',
  'gxargs',
  'ifne',
  'rlwrap',
  'setpriv',
  'numactl',
  'proxychains',
  'proxychains4',
  'torsocks',
  'systemd-run',
  'strace',
  'ltrace',
  'dtruss',
]);

const NICE_FLAGS = new Set(['-n', '--adjustment']);
const STDBUF_FLAGS = new Set(['-i', '--input', '-o', '--output', '-e', '--error']);
const TIME_FLAGS = new Set(['-f', '--format', '-o', '--output']);

const XARGS_FLAGS = new Set([
  '-I',
  '-i',
  '-J',
  '-n',
  '--max-args',
  '-P',
  '--max-procs',
  '-s',
  '--max-chars',
  '-L',
  '--max-lines',
  '-E',
  '--eof',
  '-d',
  '--delimiter',
  '-a',
  '--arg-file',
  '--replace',
  '-S',
  '-R',
]);

const HEAD_RENAMING_VALUE_FLAGS: Readonly<Record<string, ReadonlySet<string>>> = {
  gtime: TIME_FLAGS,
  gnice: NICE_FLAGS,
  gstdbuf: STDBUF_FLAGS,
  gxargs: XARGS_FLAGS,
  rlwrap: new Set([
    '-b',
    '-C',
    '-D',
    '-e',
    '-f',
    '-F',
    '-g',
    '-H',
    '-l',
    '-O',
    '-P',
    '-q',
    '-s',
    '-S',
    '-t',
    '-w',
    '-z',
  ]),
  setpriv: new Set([
    '--reuid',
    '--regid',
    '--ruid',
    '--euid',
    '--rgid',
    '--egid',
    '--groups',
    '--inh-caps',
    '--ambient-caps',
    '--bounding-set',
    '--securebits',
    '--pdeathsig',
    '--selinux-label',
    '--apparmor-profile',
    '--landlock-access',
    '--landlock-rule',
  ]),
  numactl: new Set([
    '-N',
    '--cpunodebind',
    '-m',
    '--membind',
    '-p',
    '--preferred',
    '-C',
    '--physcpubind',
    '-i',
    '--interleave',
    '--preferred-many',
    '-S',
    '--shm',
  ]),
  proxychains: new Set(['-f']),
  proxychains4: new Set(['-f']),
  torsocks: new Set(['-a', '--address', '-p', '--port', '-u', '--user', '-P', '--pass']),
  'systemd-run': new Set([
    '-u',
    '--unit',
    '-p',
    '--property',
    '-E',
    '--setenv',
    '-H',
    '--host',
    '-M',
    '--machine',
    '--description',
    '--slice',
    '--uid',
    '--gid',
    '--working-directory',
    '--service-type',
    '--nice',
    '--on-active',
    '--on-boot',
    '--on-calendar',
    '--on-startup',
    '--on-unit-active',
    '--on-unit-inactive',
    '--timer-property',
    '--expand-environment',
    '--job-mode',
    '--property-from-file',
  ]),
  strace: new Set([
    '-o',
    '-e',
    '-s',
    '-u',
    '-E',
    '-P',
    '-p',
    '-O',
    '-a',
    '-b',
    '-I',
    '-X',
    '-S',
    '-U',
    '-z',
    '-Z',
    '--output',
    '--trace',
    '--string-limit',
  ]),
  ltrace: new Set([
    '-o',
    '-e',
    '-s',
    '-u',
    '-p',
    '-n',
    '-a',
    '-A',
    '-l',
    '-L',
    '-F',
    '-w',
    '-x',
    '-b',
  ]),
  dtruss: new Set(['-b', '-n', '-t', '-p', '-W']),
  exec: new Set(['-a']),
  time: TIME_FLAGS,
  nice: NICE_FLAGS,
  ionice: new Set(['-c', '--class', '-n', '--classdata', '-p', '--pid']),
  stdbuf: STDBUF_FLAGS,
  taskset: new Set(['-c', '--cpu-list']),
  arch: new Set(['-arch', '-d', '-e']),
  xcrun: new Set(['-sdk', '--sdk', '-toolchain', '--toolchain']),
  pkexec: new Set(['--user']),
  'sandbox-exec': new Set(['-f', '-n', '-p', '-D']),
  unshare: new Set([
    '-S',
    '-G',
    '-R',
    '-w',
    '--map-user',
    '--map-group',
    '--map-users',
    '--map-groups',
    '--propagation',
    '--setgroups',
    '--root',
    '--wd',
    '--monotonic',
    '--boottime',
  ]),
  nsenter: new Set(['-t', '--target', '-S', '--setuid', '-G', '--setgid', '--wdns']),
  xargs: XARGS_FLAGS,
  watch: new Set(['-n', '--interval']),
};

const SUDO_OPTIONS: PrefixOptions = {
  valueShort: new Set('ugCDhprtURT'),
  valueLong: new Set([
    '--user',
    '--group',
    '--close-from',
    '--chdir',
    '--host',
    '--prompt',
    '--role',
    '--type',
    '--other-user',
    '--chroot',
    '--command-timeout',
  ]),
  shellShort: new Set('si'),
  shellLong: new Set(['--shell', '--login']),
  assignments: true,
};

const DOAS_OPTIONS: PrefixOptions = {
  valueShort: new Set('aCu'),
  valueLong: new Set(),
  shellShort: new Set('s'),
  shellLong: new Set(),
  assignments: false,
};

// A short bundle such as -Hu or -0I consumes the next word when its last flag takes a value.
const bundleConsumesNext = (value: string, valueFlags: ReadonlySet<string>): boolean => {
  if (!/^-[A-Za-z0-9]{2,}$/u.test(value)) {
    return false;
  }

  const flags = Array.from(value.slice(1));

  for (const [position, flag] of flags.entries()) {
    if (valueFlags.has(`-${flag}`)) {
      return position === flags.length - 1;
    }
  }

  return false;
};

const skipOptions = (
  words: readonly ShellWord[],
  start: number,
  valueFlags: ReadonlySet<string>,
): number => {
  let index = start;

  while (index < words.length) {
    const value = words[index]?.value;

    if (value === undefined) {
      break;
    }

    if (valueFlags.has(value) || bundleConsumesNext(value, valueFlags)) {
      index += 2;
    } else if (value.includes('=') && valueFlags.has(value.slice(0, value.indexOf('=')))) {
      index += 1;
    } else if (value === '--') {
      return index + 1;
    } else if (value.startsWith('-') && value !== '-') {
      index += 1;
    } else {
      break;
    }
  }

  return index;
};

const skipHeadRenamingPrefix = (invocation: ShellInvocation): number => {
  if (invocation.head === 'env') {
    const parsed = parseEnvCommand(invocation.words, invocation.range);

    if ('error' in parsed) {
      return invocation.words.length;
    }

    return parsed.splitEnd ?? parsed.start;
  }

  if (invocation.head === 'sudo' || invocation.head === 'doas') {
    return parsePrefixOptions(
      invocation.words,
      invocation.head === 'sudo' ? SUDO_OPTIONS : DOAS_OPTIONS,
    ).start;
  }

  const valueFlags = Object.hasOwn(HEAD_RENAMING_VALUE_FLAGS, invocation.head)
    ? (HEAD_RENAMING_VALUE_FLAGS[invocation.head] ?? new Set<string>())
    : new Set<string>();

  let index = skipOptions(invocation.words, 1, valueFlags);

  // Command -v/-V reports names. Only options before the operand count;
  // `command -- node -v` still executes node.
  if (
    invocation.head === 'command' &&
    invocation.words
      .slice(1, index)
      .some((word) => word.kind === 'literal' && /^-[p]*[vV][pvV]*$/u.test(word.value))
  ) {
    return invocation.words.length;
  }

  // The taskset command takes a CPU mask operand unless -c supplies a list.
  if (
    invocation.head === 'taskset' &&
    !invocation.words.slice(1, index).some((word) => /^-[A-Za-z]*c|^--cpu-list/u.test(word.value))
  ) {
    index += 1;
  }

  return index;
};

const namedFlagValueIndex = (
  words: readonly ShellWord[],
  flags: ReadonlySet<string>,
  start = 1,
): number | null => {
  for (let index = start; index < words.length; index += 1) {
    const value = words[index]?.value;

    if (value !== undefined) {
      if (flags.has(value)) {
        return index + 1 < words.length ? index + 1 : null;
      }

      for (const flag of flags) {
        if (value.startsWith(`${flag}=`)) {
          return index;
        }
      }
    }
  }

  return null;
};

const FD_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-e',
  '--extension',
  '-t',
  '--type',
  '-E',
  '--exclude',
  '-d',
  '--max-depth',
  '--min-depth',
  '--exact-depth',
  '-c',
  '--color',
  '--changed-within',
  '--changed-before',
  '-S',
  '--size',
  '-o',
  '--owner',
  '-j',
  '--threads',
  '-g',
  '--glob',
  '--format',
  '--max-results',
  '--ignore-file',
  '--search-path',
  '--base-directory',
  '--path-separator',
  '--and',
]);

const pathLike = (value: string): boolean =>
  value === '/' ||
  value === '~' ||
  value === '.' ||
  value === '..' ||
  value.startsWith('/') ||
  value.startsWith('~/') ||
  value.startsWith('./') ||
  value.startsWith('../') ||
  /^\$\{?HOME\}?(?:\/|$)/u.test(value);

const pathDanger = (value: string): number => {
  if (value === '/') {
    return 100;
  }

  if (value === '~' || /^\$\{?HOME\}?(?:\/|$)/u.test(value)) {
    return 90;
  }

  if (/^\/(?:etc|usr|bin|sbin|System|Library|var|boot|root|home)(?:\/|$)/u.test(value)) {
    return 80;
  }

  if (value.startsWith('/Users/')) {
    return 70;
  }

  if (value.startsWith('/')) {
    return 60;
  }

  if (value.startsWith('../')) {
    return 40;
  }

  return 10;
};

const pickExecRoot = (
  words: readonly ShellWord[],
  execFlagIndex: number,
  kind: 'fd' | 'find',
): ShellWord => {
  const candidates: ShellWord[] = [];

  for (let index = 1; index < execFlagIndex; index += 1) {
    const word = words[index];

    if (word !== undefined && kind === 'fd' && FD_VALUE_FLAGS.has(word.value)) {
      index += 1;
    } else if (word?.value.startsWith('-') === true) {
      if (kind === 'find') {
        break;
      }
    } else if (word !== undefined && pathLike(word.value)) {
      candidates.push(word);
    }
  }

  candidates.sort((left, right) => pathDanger(right.value) - pathDanger(left.value));

  return (
    candidates[0] ?? {
      source: '.',
      value: '.',
      kind: 'literal',
      range: words[0]?.range ?? { start: 0, end: 0 },
      quoted: false,
    }
  );
};

const FD_EXEC_FLAGS: ReadonlySet<string> = new Set(['-x', '-X', '--exec', '--exec-batch']);
const FD_PLACEHOLDERS: ReadonlySet<string> = new Set(['{}', '{/}', '{//}', '{.}', '{/.}']);
const FIND_EXEC_FLAGS: ReadonlySet<string> = new Set(['-exec', '-execdir', '-ok', '-okdir']);
const FIND_PLACEHOLDERS: ReadonlySet<string> = new Set(['{}']);

const RTK_WRAPPER_SUBCOMMANDS: ReadonlySet<string> = new Set([
  'run',
  'proxy',
  'err',
  'test',
  'summary',
]);

interface PrefixWrapper {
  readonly valueFlags: ReadonlySet<string>;
  readonly skipPositionals: number;
  readonly shellFlag: boolean;
  /** A positional operand is absent when one of these options appears. */
  readonly skipPositionalsUnless?: readonly string[];
  /** Options that take a value on some platforms only; each variant is inspected. */
  readonly ambiguousValueFlags?: readonly string[];
}

const PREFIX_WRAPPERS: Readonly<Record<string, PrefixWrapper>> = {
  timeout: {
    valueFlags: new Set(['-s', '--signal', '-k', '--kill-after']),
    skipPositionals: 1,
    shellFlag: false,
  },
  gtimeout: {
    valueFlags: new Set(['-s', '--signal', '-k', '--kill-after']),
    skipPositionals: 1,
    shellFlag: false,
  },
  faketime: { valueFlags: new Set(), skipPositionals: 1, shellFlag: false },
  chroot: { valueFlags: new Set(['--userspec', '--groups']), skipPositionals: 1, shellFlag: false },
  flock: {
    valueFlags: new Set(['-w', '--wait', '--timeout', '-E', '--conflict-exit-code']),
    skipPositionals: 1,
    shellFlag: true,
  },
  su: { valueFlags: new Set(), skipPositionals: 0, shellFlag: true },
  runuser: {
    valueFlags: new Set([
      '-u',
      '--user',
      '-g',
      '--group',
      '-G',
      '--supp-group',
      '-s',
      '--shell',
      '-w',
      '--whitelist-environment',
    ]),
    skipPositionals: 1,
    skipPositionalsUnless: ['-u', '--user'],
    shellFlag: true,
  },
  script: {
    valueFlags: new Set(['-F', '-E', '-I', '-O', '-B', '-T', '-m', '-o']),
    skipPositionals: 1,
    shellFlag: true,
    ambiguousValueFlags: ['-t'],
  },
};

export type { PrefixWrapper };

export {
  FD_EXEC_FLAGS,
  FD_PLACEHOLDERS,
  FIND_EXEC_FLAGS,
  FIND_PLACEHOLDERS,
  HEAD_RENAMING_HEADS,
  PREFIX_WRAPPERS,
  RTK_WRAPPER_SUBCOMMANDS,
  SHELL_WRAPPER_HEADS,
  hasScriptOperand,
  namedFlagValueIndex,
  pickExecRoot,
  skipHeadRenamingPrefix,
  skipOptions,
  DOAS_OPTIONS,
  SUDO_OPTIONS,
};
