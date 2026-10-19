import type { ShellProgram, ShellWord } from '../lib/bash/types';

// Python's tempfile module follows these variables. The analyzer models the system
// temporary directory, so a command that sets one cannot be inspected.
const TEMP_DIRECTORY_VARIABLES = ['TMPDIR', 'TMP', 'TEMP', 'TMPPATH'];

const ASSIGNMENT = new RegExp(
  `(?:^|[\\s;&|'"])(?:${TEMP_DIRECTORY_VARIABLES.join('|')})\\s*=`,
  'u',
);

// Wrappers that pass their leading words to the program they start. A computed word in
// one of them can hide a "TMPDIR=..." assignment that no static scan can read.
const ENVIRONMENT_WRAPPERS = new Set([
  'env',
  'sudo',
  'doas',
  'xargs',
  'exec',
  'command',
  'builtin',
  'nohup',
  'setsid',
  'nice',
  'ionice',
  'time',
  'timeout',
  'chronic',
  'stdbuf',
  'unbuffer',
  'taskset',
  'watch',
]);

// Programs that load variables from a file or a secret store before the next command runs. What
// they export cannot be read here, and it may include one of the variables above.
const ENVIRONMENT_LOADERS = new Set([
  'source',
  '.',
  'eval',
  'dotenvx',
  'dotenv',
  'direnv',
  'op',
  'doppler',
  'infisical',
  'aws-vault',
]);

const ENV_FILE_VARIABLE = /(?:^|_)ENV_FILE$|^DOTENV/u;

const mentionsAssignment = (word: ShellWord): boolean =>
  ASSIGNMENT.test(word.value) || ASSIGNMENT.test(word.source);

const basename = (head: string): string => head.slice(head.lastIndexOf('/') + 1);

/**
 * True when the submitted command can change the directory that `tempfile` uses. The check
 * reads the resolved words of every invocation, including the wrappers (`env`, `nice`,
 * `command`, `time`, `timeout`) that the shell analysis lists beside the interpreter, so a
 * wrapper assignment counts the same as a leading one. The inline source word is skipped:
 * code that edits its own environment is judged by the code analyzer.
 */
const setsTemporaryDirectory = (program: ShellProgram, source: string): boolean => {
  if (
    program.environmentAssignments?.some(
      (name) => TEMP_DIRECTORY_VARIABLES.includes(name) || ENV_FILE_VARIABLE.test(name),
    ) === true
  ) {
    return true;
  }

  if (
    program.invocations.some((invocation) => ENVIRONMENT_LOADERS.has(basename(invocation.head)))
  ) {
    return true;
  }

  return program.invocations.some((invocation) => {
    const wrapper = ENVIRONMENT_WRAPPERS.has(basename(invocation.head));

    return invocation.words.slice(1).some((word) => {
      if (word.value === source) {
        return false;
      }

      return mentionsAssignment(word) || (wrapper && word.kind === 'dynamic');
    });
  });
};

export { setsTemporaryDirectory };
