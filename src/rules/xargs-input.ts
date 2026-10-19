import type { ShellInvocation } from '../lib/bash';
import { deny, merge, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { readProtect } from './read-protect';

// `xargs` hands the lines of its input file to the command it runs. A protected file named as
// that input leaks its text through the command's errors and arguments.

const VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '-I',
  '-J',
  '-n',
  '-P',
  '-s',
  '-L',
  '-E',
  '-d',
]);

// Only xargs options come before the command; later `-a` flags belong to that command.
const inputFileOperands = (command: ShellInvocation): readonly string[] => {
  const files: string[] = [];
  const words = command.words.slice(1);

  for (let index = 0; index < words.length; index += 1) {
    const value = words[index]?.value ?? '';

    if (!value.startsWith('-') || value === '--') {
      break;
    }

    if (value === '-a' || value === '--arg-file') {
      const next = words[index + 1];
      index += 1;
      files.push(next?.kind === 'literal' ? next.value : '');
    } else if (value.startsWith('--arg-file=')) {
      files.push(value.slice('--arg-file='.length));
    } else if (/^-a./u.test(value)) {
      files.push(value.slice(2));
    } else if (VALUE_OPTIONS.has(value)) {
      index += 1;
    }
  }

  for (const redirect of command.redirects) {
    if (redirect.op === '<') {
      files.push(redirect.target.kind === 'literal' ? redirect.target.value : '');
    }
  }

  return files;
};

const xargsInputDecision = (command: ShellInvocation): Decision | null => {
  const decisions: Decision[] = [];

  for (const file of inputFileOperands(command)) {
    const resolved = file === '' ? null : resolvePhysicalPath(file, command.cwd);

    if (resolved === null) {
      decisions.push(
        deny(
          'xargs-input-unresolved',
          'xargs reads its input from a file that Tripwire cannot resolve. Use a literal path and a known working directory.',
        ),
      );
    } else {
      const read = readProtect({ file_path: resolved });

      if (read.kind !== 'allow') {
        decisions.push(read);
      }
    }
  }

  return decisions.length === 0 ? null : merge(decisions);
};

export { xargsInputDecision };
