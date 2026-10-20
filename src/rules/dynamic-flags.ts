import type { ShellInvocation, ShellProgram, ShellWord } from '../lib/bash';
import { deny, type Decision } from '../lib/decision';

// An unquoted computed word can split into options, so it can turn a harmless call into a
// destructive one: `find . $T` with `T='-delete'`, `gh api x $T` with `T='-X DELETE'`. Literal
// variable values are already expanded into words before the rules run. A word that stays
// computed in an option position is rejected for the commands whose options change what they do.
// `chmod` and `dd` already reject every computed word except a plain glob or a numeric operand.

const GUARDED_HEADS: ReadonlySet<string> = new Set([
  'find',
  'gh',
  'rm',
  'curl',
  'tar',
  'xargs',
  'rsync',
  'mv',
  'cp',
  'ln',
]);

// Flags whose next word is a value, not another option.
const VALUE_FLAGS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [
    'find',
    new Set([
      '-name',
      '-iname',
      '-path',
      '-ipath',
      '-regex',
      '-iregex',
      '-type',
      '-maxdepth',
      '-mindepth',
      '-mtime',
      '-mmin',
      '-newer',
      '-size',
      '-perm',
      '-user',
      '-group',
      '-lname',
      '-wholename',
    ]),
  ],
  [
    'curl',
    new Set([
      '-o',
      '-H',
      '-d',
      '-u',
      '-A',
      '-e',
      '-b',
      '-c',
      '-F',
      '-T',
      '-w',
      '-m',
      '--output',
      '--header',
      '--data',
      '--data-raw',
      '--user',
      '--user-agent',
      '--max-time',
      '--connect-timeout',
    ]),
  ],
  ['xargs', new Set(['-I', '-n', '-P', '-s', '-L', '-E', '-d', '-a'])],
  ['rsync', new Set(['-e', '--exclude', '--include', '--rsh'])],
  ['cp', new Set(['-t', '--target-directory'])],
  ['mv', new Set(['-t', '--target-directory'])],
  ['ln', new Set(['-t', '--target-directory'])],
]);

const TAR_VALUE_FLAG = /^(?:-[A-Za-z]*[fCTX]|--file|--directory|--files-from|[A-Za-z]*[fCTX])$/u;

const startsWithComputation = (word: ShellWord): boolean =>
  word.kind === 'dynamic' &&
  !word.quoted &&
  word.segmentTemplate === undefined &&
  /^[$`]/u.test(word.source);

const isValue = (seg: ShellInvocation, previous: ShellWord | undefined, index: number): boolean => {
  if (previous?.kind !== 'literal') {
    return seg.head === 'tar' && index > 1;
  }

  if (seg.head === 'tar') {
    // Source operands follow the flags; only the flag word and unknown dash options matter.
    return index > 1 && (TAR_VALUE_FLAG.test(previous.value) || !previous.value.startsWith('-'));
  }

  // The first word after `find` may be a path operand.
  return (
    VALUE_FLAGS.get(seg.head)?.has(previous.value) === true || (seg.head === 'find' && index === 1)
  );
};

// A word that begins with one variable and then literal text: `$S/x`, `"$S"/x`, `${S}.bak`.
const VARIABLE_THEN_TEXT =
  /^"?\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?<bare>[A-Za-z_][A-Za-z0-9_]*))"?(?<rest>[^$`"'(){}]+)$/u;

const WHITESPACE = /\s/u;

// A word that starts with a variable cannot start with `-` when the variable holds a known
// value that does not, and a literal tail after the variable keeps the word one argument.
const knownBase = (word: ShellWord, seg: ShellInvocation): boolean => {
  const match = VARIABLE_THEN_TEXT.exec(word.source);
  const name = match?.groups?.['braced'] ?? match?.groups?.['bare'];
  const binding = name === undefined ? undefined : seg.bindings.get(name);

  if (match === null || binding === undefined) {
    return false;
  }

  const rest = match.groups?.['rest'] ?? '';
  const values = binding.kind === 'literal' ? [binding.value] : (binding.candidates ?? null);

  // An unquoted value that holds a space splits into words. A tail with a path separator or a
  // dot cannot end a word that `rm`, `cp`, `mv` and the other guarded commands read as options.
  return (
    values?.every(
      (value) =>
        !value.startsWith('-') && (word.quoted || !WHITESPACE.test(value) || /[/.]/u.test(rest)),
    ) === true
  );
};

// A variable that holds a known value starting with `/` is a path, never an option.
const knownPathBase = (word: ShellWord, seg: ShellInvocation): boolean => {
  const match =
    /^"?\$(?:\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?<bare>[A-Za-z_][A-Za-z0-9_]*))"?$/u.exec(
      word.source,
    );

  const name = match?.groups?.['braced'] ?? match?.groups?.['bare'];
  const binding = name === undefined ? undefined : seg.bindings.get(name);

  return (
    binding?.kind === 'literal' &&
    binding.value.startsWith('/') &&
    (word.quoted || !WHITESPACE.test(binding.value))
  );
};

// A variable that a sourced file may have set, followed at once by `/` and literal text, in a
// `cp` or `mv` operand: `$STAGE/fixtures/a.pdf`. A word that starts `-` and continues with `/`
// is not an option these commands act on (`cp` and `mv` read `-t/dir` only as a destination
// that the command line spells out). This is the one place where an unknown variable passes.
// `rm` and the other guarded commands keep the stricter rule.
const SOURCED_OPERAND =
  /^"?\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)"?\/[^$`"'(){}]*$/u;

const sourcedOperand = (word: ShellWord, seg: ShellInvocation, program: ShellProgram): boolean =>
  ['cp', 'mv'].includes(seg.head) &&
  SOURCED_OPERAND.test(word.source) &&
  program.invocations.some((other) => other.id < seg.id && ['.', 'source'].includes(other.head));

const harmlessComputation = (
  word: ShellWord,
  seg: ShellInvocation,
  program: ShellProgram,
): boolean =>
  word.candidates?.every((value) => value === '' || !value.startsWith('-')) === true ||
  knownBase(word, seg) ||
  knownPathBase(word, seg) ||
  sourcedOperand(word, seg, program);

const dynamicFlagDecision = (seg: ShellInvocation, program: ShellProgram): Decision | null => {
  if (
    !GUARDED_HEADS.has(seg.head) ||
    seg.synthetic ||
    (seg.head === 'gh' && seg.tokens[1] !== 'api')
  ) {
    return null;
  }

  for (let index = 1; index < seg.words.length; index += 1) {
    const word = seg.words[index];

    if (word === undefined) {
      break;
    }

    if (word.kind === 'literal' && word.value === '--') {
      return null;
    }

    // Everything after the xargs command belongs to that command, which is inspected on its own.
    if (seg.head === 'xargs' && word.kind === 'literal' && !word.value.startsWith('-')) {
      return null;
    }

    if (
      startsWithComputation(word) &&
      !isValue(seg, seg.words[index - 1], index) &&
      !harmlessComputation(word, seg, program)
    ) {
      return deny(
        'dynamic-option-word',
        `The computed word ${word.source} in \`${seg.head}\` could expand into options such as -exec, -X, -delete, or -rf, and Tripwire cannot see which. Put the value in double quotes so it stays one argument, assign it a literal value first, or write the options out.`,
      );
    }
  }

  return null;
};

export { dynamicFlagDecision };
