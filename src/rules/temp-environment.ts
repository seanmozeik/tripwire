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
    program.environmentAssignments?.some((name) => TEMP_DIRECTORY_VARIABLES.includes(name)) === true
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
