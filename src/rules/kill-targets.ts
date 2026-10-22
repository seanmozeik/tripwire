import { homedir, userInfo } from 'node:os';
import path from 'node:path';

import type { ShellInvocation, ShellProgram, ShellWord } from '../lib/bash';
import { deny, type Decision } from '../lib/decision';

// `kill` takes process IDs, so a computed target is safe when Tripwire can see where the numbers
// come from. These shapes name their source: a command substitution of `lsof -t` with a selector,
// `pgrep` with a pattern, or `cat` of a PID file, a `for` loop over such substitutions, and an
// `xargs kill` fed by the same commands. A PID from an arbitrary variable stays blocked, because
// it can be `0`, `1`, `-1`, or a process group that the command line never shows.

const KILL_MESSAGE =
  'Tripwire cannot classify this `kill` target or signal. Computed targets pass only from `$(lsof -t <selector>)`, `$(pgrep [-f] <pattern>)`, `$(cat <name>.pid)`, a `for` loop over those, or `xargs kill` fed by them. Otherwise read the PID first, then run `kill <literal pid>` with the value you saw.';

const KILL_ALL_MESSAGE =
  'kill with PID 0, 1 or -1 (or a process group) signals every process you own or the init process. Refuse. Kill the specific PID that you found with `lsof -t -i :PORT` or `pgrep`.';

const BROAD_MESSAGE =
  '`pkill` and `killall` need a specific process name or pattern. A bare call, `.`, or `.*` signals every process that the account can reach. Name the process, for example `pkill -f vite`.';

const OPTION_AFTER_PATTERN_MESSAGE =
  "macOS `pkill` and `killall` read every word after the first pattern as another pattern, so an option placed after it (such as `-U user` or `-P 1`) is not an option. It adds patterns that match other processes, such as every process whose command line contains the user name or the digit 1. Kill one known PID with `kill <pid>`, or put every option before the pattern, for example `pkill -KILL -f 'sleep 600'`.";

// -------- command substitutions that print process IDs --------

// `-tnP`, `-ti :3000`, `-ti:3000`, `-iTCP:3000`, `-c name`: output flags, then one selector option.
const LSOF_FLAGS =
  /^-(?<plain>[tnPwlbV]*)(?:(?<option>[icp])(?<attached>[A-Za-z0-9:@.[\]%,+._-]*))?$/u;

const LSOF_STATE = /^-s[A-Za-z]+:[A-Za-z,^]+$/u;
const LSOF_DIRECTORY_FLAGS: ReadonlySet<string> = new Set(['+D', '+d']);

interface LsofStep {
  readonly terse: boolean;
  readonly selector: boolean;
  /** Words after this one that the step used. */
  readonly skip: number;
}

const lsofStep = (word: string, next: string | undefined): LsofStep | null => {
  const flags = LSOF_FLAGS.exec(word)?.groups;
  const terse = flags?.['plain']?.includes('t') === true;

  if (
    LSOF_DIRECTORY_FLAGS.has(word) ||
    (flags?.['option'] !== undefined && flags['attached'] === '')
  ) {
    // The selector value is the next word.
    return next === undefined || next === '' || next.startsWith('-')
      ? null
      : { terse, selector: true, skip: 1 };
  }

  if (flags !== undefined && word !== '-') {
    return { terse, selector: flags['option'] !== undefined, skip: 0 };
  }

  // `-a` ANDs the selectors and a state filter narrows them. Neither adds a process.
  if (word === '-a' || LSOF_STATE.test(word)) {
    return { terse: false, selector: false, skip: 0 };
  }

  return word.startsWith('-') || word.startsWith('+')
    ? null
    : { terse: false, selector: true, skip: 0 };
};

const lsofSelector = (words: readonly string[]): boolean => {
  let terse = false;
  let selector = false;

  for (let index = 0; index < words.length; index += 1) {
    const step = lsofStep(words[index] ?? '', words[index + 1]);

    if (step === null) {
      return false;
    }

    terse ||= step.terse;
    selector ||= step.selector;
    index += step.skip;
  }

  return terse && selector;
};

const PGREP_FLAG = /^-[fxino]+$/u;

// Paths that every process of the user, or of the system, can show in its command line.
const SYSTEM_ROOTS = ['/Users', '/Library', '/System', '/usr', '/bin', '/private'];

const namesTheUser = (text: string, home: string): boolean => {
  const names = [userInfo().username, path.basename(home)].map((name) => name.toLowerCase());

  return (
    names.includes(text) ||
    [home, ...SYSTEM_ROOTS].some((root) => root.toLowerCase().includes(text))
  );
};

const LITERAL_RUN_LENGTH = 3;

// The longest run of literal letters and digits in one regex branch. A bracket expression of one
// character is that character. A character before `*`, `?` or `{` may be absent, so it does not
// count, and `.`, a class such as `\d` or a range such as `[a-z]` ends a run.
const longestLiteralRun = (branch: string): number => {
  let longest = 0;
  let run = 0;

  const end = (): void => {
    longest = Math.max(longest, run);
    run = 0;
  };

  for (let index = 0; index < branch.length; index += 1) {
    const char = branch[index] ?? '';

    if (char === '\\') {
      index += 1;
      end();
    } else if (char === '[') {
      const close = branch.indexOf(']', index + 2);
      const body = close === -1 ? '' : branch.slice(index + 1, close);

      if (/^[A-Za-z0-9]$/u.test(body)) {
        run += 1;
      } else {
        end();
      }

      index = close === -1 ? branch.length : close;
    } else if (char === '*' || char === '?' || char === '{') {
      run = Math.max(0, run - 1);
      end();
    } else if (/[A-Za-z0-9]/u.test(char)) {
      run += 1;
    } else {
      end();
    }
  }

  end();

  return longest;
};

// A kill pattern is an extended regular expression. Every branch must hold a literal run of three
// letters or digits, must not be only digits, and must not be the user name or a part of the home
// directory or a system directory, because such a branch matches every process of the user.
const specificPattern = (pattern: string, home: string): boolean =>
  pattern
    .split(/\\?\|/u)
    .map((branch) => branch.replaceAll(/[()^$]/gu, ''))
    .every(
      (branch) =>
        longestLiteralRun(branch) >= LITERAL_RUN_LENGTH &&
        !/^\d+$/u.test(branch) &&
        !namesTheUser(branch.toLowerCase(), home),
    );

// `-l`, `-a` and `-d` change the output from bare PIDs, and any other option is unread.
const pgrepPattern = (words: readonly string[], home: string): boolean => {
  const operands = words.filter((word) => !PGREP_FLAG.test(word));

  return (
    operands.length === 1 &&
    !operands.some((word) => word.startsWith('-')) &&
    specificPattern(operands[0] ?? '', home)
  );
};

const FILE_SPECIAL: ReadonlySet<string> = new Set(['*', '?', '[', ']', '{', '}', '$', '`']);

const catPidFile = (words: readonly string[]): boolean => {
  const [file, ...rest] = words;

  return (
    rest.length === 0 &&
    file !== undefined &&
    !file.startsWith('-') &&
    !file.split('').some((char) => FILE_SPECIAL.has(char)) &&
    /pid/iu.test(path.posix.basename(file))
  );
};

const literalArguments = (seg: ShellInvocation): readonly string[] | null =>
  seg.words.slice(1).every((word) => word.kind === 'literal')
    ? seg.words.slice(1).map((word) => word.value)
    : null;

const readsNothingElse = (seg: ShellInvocation): boolean =>
  seg.redirects.every(
    (redirect) =>
      (redirect.op === '>' || redirect.op === '>>') &&
      redirect.target.kind === 'literal' &&
      redirect.target.value === '/dev/null',
  );

const isProducer = (seg: ShellInvocation): boolean => {
  const args = literalArguments(seg);

  if (args === null || !readsNothingElse(seg)) {
    return false;
  }

  if (seg.head === 'lsof') {
    return lsofSelector(args);
  }

  if (seg.head === 'pgrep') {
    return pgrepPattern(args, seg.home ?? homedir());
  }

  return seg.head === 'cat' && catPidFile(args);
};

const COUNT_FLAG = /^-\d+$/u;
const DIGITS = /^\d+$/u;
const TRIM_SETS: ReadonlySet<string> = new Set([String.raw`\n`, String.raw`\r\n`, '[:space:]']);

const windowArguments = (args: readonly string[]): boolean =>
  args.length === 0 ||
  (args.length === 1 && COUNT_FLAG.test(args[0] ?? '')) ||
  (args.length === 2 && args[0] === '-n' && DIGITS.test(args[1] ?? ''));

const filterArguments = (head: string, args: readonly string[]): boolean => {
  if (head === 'sort') {
    return args.every((arg) => /^-[unrg]+$/u.test(arg));
  }

  if (head === 'uniq') {
    return args.length === 0;
  }

  if (head === 'head' || head === 'tail') {
    return windowArguments(args);
  }

  return head === 'tr' && args.length === 2 && args[0] === '-d' && TRIM_SETS.has(args[1] ?? '');
};

// Filters keep the numbers on the lines they receive and add no process.
const isFilter = (seg: ShellInvocation): boolean => {
  const args = literalArguments(seg);

  return args !== null && readsNothingElse(seg) && filterArguments(seg.head, args);
};

// Stages of one pipeline in order, or a lone command.
const chainIsPids = (stages: readonly ShellInvocation[]): boolean => {
  const ordered = stages.toSorted((left, right) => left.id - right.id);
  const [first, ...rest] = ordered;

  return first !== undefined && isProducer(first) && rest.every((stage) => isFilter(stage));
};

// The outer parenthesis of `$(...)` closes at the last character.
const isOneSubstitution = (source: string): boolean => {
  const text = source.startsWith('"') && source.endsWith('"') ? source.slice(1, -1) : source;

  if (!text.startsWith('$(') || !text.endsWith(')')) {
    return false;
  }

  let depth = 0;
  let quote = '';

  for (let index = 1; index < text.length; index += 1) {
    const char = text[index] ?? '';

    if (quote !== '') {
      quote = char === quote ? '' : quote;
    } else if (char === '"' || char === "'") {
      quote = char;
    } else if (char === '(') {
      depth += 1;
    } else if (char === ')') {
      depth -= 1;

      if (depth === 0 && index !== text.length - 1) {
        return false;
      }
    } else if (char === '`' || char === '\\') {
      return false;
    }
  }

  return depth === 0 && quote === '';
};

const NO_OP_HEADS: ReadonlySet<string> = new Set(['true', ':']);

// `source` is the text of a word that sits at `start` in the top-level program.
const substitutionPrintsPids = (source: string, start: number, program: ShellProgram): boolean => {
  const end = start + source.length;

  if (start < 0 || program.source.slice(start, end) !== source || !isOneSubstitution(source)) {
    return false;
  }

  const inner = program.invocations.filter(
    (candidate) =>
      !candidate.synthetic &&
      !NO_OP_HEADS.has(candidate.head) &&
      candidate.range.start >= start &&
      candidate.range.end <= end,
  );

  const [first] = inner;

  if (first === undefined) {
    return false;
  }

  const pipeline = first.pipeline?.id;

  return inner.every((candidate) => candidate.pipeline?.id === pipeline) &&
    (pipeline !== undefined || inner.length === 1)
    ? chainIsPids(inner)
    : false;
};

// -------- the three computed word shapes --------

const loopListIsPids = (word: ShellWord, program: ShellProgram): boolean => {
  const { origin } = word;

  if (origin?.listSources === undefined || origin.prefix !== '' || origin.suffix !== '') {
    return false;
  }

  return origin.listSources.every(
    (source) =>
      /^[2-9]\d*$|^1\d+$/u.test(source) ||
      substitutionPrintsPids(source, program.source.indexOf(source), program),
  );
};

const xargsInputIsPids = (seg: ShellInvocation, program: ShellProgram): boolean => {
  if (seg.pipeline === undefined) {
    return false;
  }

  const { id, index } = seg.pipeline;

  const stages = program.invocations.filter(
    (candidate) =>
      !candidate.synthetic &&
      candidate.pipeline?.id === id &&
      candidate.pipeline.index < index &&
      candidate.id < seg.id,
  );

  return stages.length > 0 && chainIsPids(stages);
};

const computedPidWord = (word: ShellWord, seg: ShellInvocation, program: ShellProgram): boolean => {
  if (word.source === '<xargs-input>') {
    return xargsInputIsPids(seg, program);
  }

  if (word.origin !== undefined) {
    return loopListIsPids(word, program);
  }

  return substitutionPrintsPids(word.source, word.range.start, program);
};

// -------- the verdict --------

const SIGNAL_FLAG = /^-(?:\d{1,2}|[A-Z][A-Z0-9]{1,9})$/u;

const LIST_FLAGS: ReadonlySet<string> = new Set(['-l', '-L', '-h', '--help']);

type Operands = readonly ShellWord[] | 'list' | 'unreadable';

// The words that name processes. The first dash word names the signal; a later `-1` is a
// process group and stays an operand.
const killOperands = (seg: ShellInvocation): Operands => {
  const operands: ShellWord[] = [];
  let endOfFlags = false;
  let signalNamed = false;

  for (let index = 1; index < seg.words.length; index += 1) {
    const word = seg.words[index];
    const flag = !endOfFlags && word?.kind === 'literal' ? word.value : null;

    if (word === undefined) {
      break;
    }

    if (flag === '--') {
      endOfFlags = true;
    } else if (flag !== null && LIST_FLAGS.has(flag)) {
      return 'list';
    } else if (flag === '-s' || flag === '-n') {
      index += 1;
      signalNamed = true;

      if (seg.words[index]?.kind !== 'literal') {
        return 'unreadable';
      }
    } else if (flag !== null && !signalNamed && SIGNAL_FLAG.test(flag)) {
      signalNamed = true;
    } else {
      operands.push(word);
    }
  }

  return operands;
};

const killsEverything = (value: string): boolean =>
  /^-?\d+$/u.test(value) ? Number(value) <= 1 : value.startsWith('-');

const killDecision = (seg: ShellInvocation, program: ShellProgram): Decision | null => {
  const operands = killOperands(seg);

  if (operands === 'list') {
    return null;
  }

  if (operands === 'unreadable') {
    return deny('unsupported-shell-structure', KILL_MESSAGE);
  }

  if (operands.some((word) => word.kind === 'literal' && killsEverything(word.value))) {
    return deny('kill-all', KILL_ALL_MESSAGE);
  }

  return operands.every(
    (word) =>
      word.kind === 'literal' ||
      word.kind === 'background-pid' ||
      computedPidWord(word, seg, program),
  )
    ? null
    : deny('unsupported-shell-structure', KILL_MESSAGE);
};

// Options that take a value, from `man pkill` and `man killall` on macOS. `-s` is a GNU procps
// session selector that macOS rejects, so it is read as a selector and cannot do harm there.
const PKILL_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-F',
  '-G',
  '-P',
  '-U',
  '-g',
  '-t',
  '-u',
  '-s',
]);

const KILLALL_VALUE_FLAGS: ReadonlySet<string> = new Set(['-u', '-t', '-c']);

// `-f'sleep 600'`: flags that end in `-f`, then a pattern that no flag letter run could spell.
const ATTACHED_PATTERN = /^-[ILafilnovx]*f(?<pattern>.*[^ILafilnovx].*|.{3,})$/u;
const ATTACHED_SELECTOR = /^-(?<flag>[uUgGtPFc])(?<value>.+)$/u;
const SELECTOR_WITH_NUMBER = /^-[uUgGtPFc]\d+$/u;
const WILDCARD = /[*?[\]]/u;
const ID_LIST_ENTRY = /^\d+$/u;

// A user (`-u`, `-U`) or group (`-G`) selector names every process of that user or group, so it
// never makes a call specific. A parent (`-P`), process group (`-g`) or session (`-s`) selector
// is specific for a list of numbers other than 0 and 1: 0 is the caller's own group or the
// kernel, and 1 is launchd or init, whose children are every daemon. `-t` names a terminal, and
// a single dash names every process without one. `-F` names the process in one PID file.
const specificSelector = (flag: string, value: string): boolean => {
  if (flag === 'P' || flag === 'g' || flag === 's') {
    return value.split(',').every((entry) => ID_LIST_ENTRY.test(entry) && Number(entry) > 1);
  }

  return (
    (flag === 't' || flag === 'F') &&
    value !== '' &&
    !value.startsWith('-') &&
    !WILDCARD.test(value) &&
    /[A-Za-z0-9]/u.test(value)
  );
};

// MacOS `pkill`, `pgrep` and `killall` stop reading options at the first operand, so every word
// after it is one more pattern. `-signal` is an option too, and `pkill` reads it only first.
const isSignal = (word: string, seg: ShellInvocation, index: number): boolean =>
  SIGNAL_FLAG.test(word) &&
  !SELECTOR_WITH_NUMBER.test(word) &&
  (seg.head === 'killall' || index === 1);

interface PatternScan {
  readonly operands: string[];
  readonly users: string[];
  selected: boolean;
  optionAfterOperand: boolean;
  computed: boolean;
}

// One selector option: `-c` adds a name pattern, a user selector adds a user name that a pattern
// must not repeat, and the rest may name one specific target.
const scanSelector = (scan: PatternScan, flag: string, value: string): void => {
  if (flag === 'c' || flag === 'pattern') {
    scan.operands.push(value);
  } else if (flag === 'u' || flag === 'U') {
    scan.users.push(value);
  } else {
    scan.selected ||= specificSelector(flag, value);
  }
};

const attachedOption = (text: string): { flag: string; value: string } | undefined => {
  const selector = ATTACHED_SELECTOR.exec(text)?.groups;
  const pattern = ATTACHED_PATTERN.exec(text)?.groups?.['pattern'];

  if (selector !== undefined) {
    return { flag: selector['flag'] ?? '', value: selector['value'] ?? '' };
  }

  return pattern === undefined ? undefined : { flag: 'pattern', value: pattern };
};

const literalValue = (word: ShellWord | undefined): string =>
  word?.kind === 'literal' ? word.value : '';

// `pkill` and `killall` match by name or by a selector (`-P ppid`, `-g pgrp`, `-t tty`, `-F file`).
// A call is broad when it has neither a specific selector nor a name, or when a name matches
// everything. Options must come before the first operand. A computed operand cannot be judged.
const scanPattern = (seg: ShellInvocation): PatternScan => {
  const valueFlags = seg.head === 'killall' ? KILLALL_VALUE_FLAGS : PKILL_VALUE_FLAGS;

  const scan: PatternScan = {
    operands: [],
    users: [],
    selected: false,
    optionAfterOperand: false,
    computed: false,
  };

  let endOfFlags = false;

  for (let index = 1; index < seg.words.length; index += 1) {
    const word = seg.words[index];

    const text = word?.kind === 'literal' ? word.value : null;
    const attached = attachedOption(text ?? '');

    if (text === null) {
      scan.computed = true;
    } else if (endOfFlags || !text.startsWith('-')) {
      scan.operands.push(text);
    } else if (text === '--') {
      endOfFlags = true;
    } else if (scan.operands.length > 0) {
      scan.optionAfterOperand = true;
    } else if (valueFlags.has(text)) {
      index += 1;
      scanSelector(scan, text.slice(1), literalValue(seg.words[index]));
    } else if (attached !== undefined && !isSignal(text, seg, index)) {
      scanSelector(scan, attached.flag, attached.value);
    }
  }

  return scan;
};

// A pattern that repeats a `-u` or `-U` user name matches every process that shows the name.
const specificOperand = (operand: string, users: readonly string[], home: string): boolean =>
  specificPattern(operand, home) && !users.includes(operand);

const patternDecision = (seg: ShellInvocation): Decision | null => {
  const scan = scanPattern(seg);

  if (scan.optionAfterOperand) {
    return deny('kill-options-after-pattern', OPTION_AFTER_PATTERN_MESSAGE);
  }

  const home = seg.home ?? homedir();
  const named = scan.operands.length > 0;

  return scan.computed ||
    (!named && !scan.selected) ||
    scan.operands.some((operand) => !specificOperand(operand, scan.users, home))
    ? deny('kill-broad-pattern', BROAD_MESSAGE)
    : null;
};

const killTargetDecision = (seg: ShellInvocation, program: ShellProgram): Decision | null => {
  if (seg.head === 'kill') {
    return killDecision(seg, program);
  }

  return seg.head === 'pkill' || seg.head === 'killall' ? patternDecision(seg) : null;
};

export { killTargetDecision };
