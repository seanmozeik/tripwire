import path from 'node:path';

import type { ShellInvocation, ShellProgram, ShellWord } from '../../lib/bash';
import { type Decision, deny } from '../../lib/decision';
import { classifyReadPath, type ReadClassification } from '../read-protect';
import { SAFE_HEADS } from './heads';

// A reader that gets its file names from a search or a listing never names the file itself:
// `find . -name '.env*' -exec cat {} +`, `ls ~/.ssh | xargs cat`. The rule looks at the producer
// of the names and at the `find` filters, and denies when they can select a protected file.

const FIND_EXEC = new Set(['-exec', '-execdir', '-ok', '-okdir']);

const FIND_NAME_TESTS = new Set([
  '-name',
  '-iname',
  '-path',
  '-ipath',
  '-wholename',
  '-iwholename',
]);

const FIND_REGEX_TESTS = new Set(['-regex', '-iregex']);
const WHOLE_PATH_TESTS = new Set(['-path', '-ipath', '-wholename', '-iwholename']);
const XARGS_INPUT = '<xargs-input>';

// Names and paths that a protected-file rule covers, one sample of each shape.
const SAMPLE_PATHS: readonly string[] = [
  '/home/user/.env',
  '/home/user/.env.local',
  '/home/user/.env.production',
  '/home/user/.dev.vars',
  '/home/user/.ssh/id_rsa',
  '/home/user/.ssh/id_ed25519',
  '/home/user/.ssh/config',
  '/home/user/.aws/credentials',
  '/home/user/.gnupg/pubring.kbx',
  '/home/user/.netrc',
  '/home/user/.pgpass',
  '/home/user/.git-credentials',
  '/home/user/.docker/config.json',
  '/home/user/.kube/config',
  '/home/user/.config/gh/hosts.yml',
  '/home/user/.npmrc',
  '/home/user/.pypirc',
  '/home/user/.my.cnf',
  '/home/user/.zsh_history',
  '/home/user/.bash_history',
  '/home/user/secrets.json',
  '/home/user/credentials',
  '/home/user/server.pem',
  '/home/user/server.key',
  '/home/user/terraform.tfstate',
  '/home/user/prod.tfvars',
  '/home/user/service-account.json',
  '/home/user/Library/Keychains/login.keychain-db',
];

let cachedSamples: readonly string[] | null = null;

// The samples are fixed fictional paths, so the protected subset is the same for every program.
const protectedSamples = (): readonly string[] => {
  cachedSamples ??= SAMPLE_PATHS.filter((sample) => classifyReadPath(sample) !== null);

  return cachedSamples;
};

const globToRegExp = (pattern: string, flags: string): RegExp | null => {
  let source = '';

  for (const char of pattern) {
    if (char === '*') {
      source += '.*';
    } else if (char === '?') {
      source += '.';
    } else {
      source += char.replaceAll(/[$()+.[\\\]^{|}]/gu, String.raw`\$&`);
    }
  }

  try {
    return new RegExp(`^${source}$`, flags);
  } catch {
    return null;
  }
};

const patternSelectsProtected = (
  pattern: string,
  whole: boolean,
  insensitive: boolean,
): boolean => {
  const matcher = globToRegExp(pattern, insensitive ? 'iu' : 'u');

  return (
    matcher !== null &&
    protectedSamples().some((sample) => matcher.test(whole ? sample : path.basename(sample)))
  );
};

const regexSelectsProtected = (pattern: string, insensitive: boolean): boolean => {
  try {
    const matcher = new RegExp(pattern, insensitive ? 'iu' : 'u');

    return protectedSamples().some((sample) => matcher.test(sample));
  } catch {
    return true;
  }
};

/** True when a `find` filter can select a protected file. */
const findSelectsProtected = (command: ShellInvocation): boolean => {
  const { words } = command;

  return words.some((word, index) => {
    const next = words[index + 1]?.value;

    if (next === undefined) {
      return false;
    }

    if (FIND_NAME_TESTS.has(word.value)) {
      return patternSelectsProtected(
        next,
        WHOLE_PATH_TESTS.has(word.value),
        word.value.startsWith('-i'),
      );
    }

    return (
      FIND_REGEX_TESTS.has(word.value) && regexSelectsProtected(next, word.value === '-iregex')
    );
  });
};

const innerReaderOfFind = (command: ShellInvocation): boolean => {
  const { words } = command;

  for (const [index, word] of words.entries()) {
    if (FIND_EXEC.has(word.value)) {
      const inner = words[index + 1]?.value ?? '';
      const head = inner.slice(inner.lastIndexOf('/') + 1);

      if (!SAFE_HEADS.has(head)) {
        return true;
      }
    }
  }

  return false;
};

const feedsXargs = (command: ShellInvocation): boolean =>
  command.synthetic && command.words.some((word) => word.source === XARGS_INPUT);

const producerOperands = (producer: ShellInvocation): readonly ShellWord[] =>
  producer.words.slice(1).filter((word) => !word.value.startsWith('-') && word.kind !== 'dynamic');

interface PipelineChecks {
  readonly classify: (word: ShellWord, cwd: string | null) => ReadClassification | null;
}

const producerDecision = (
  producer: ShellInvocation,
  checks: PipelineChecks,
): ReadClassification | null => {
  for (const word of producerOperands(producer)) {
    const found = checks.classify(word, producer.cwd);

    if (found !== null) {
      return found;
    }
  }

  if (producer.head === 'find' && findSelectsProtected(producer)) {
    return {
      rule: 'read-env',
      label: 'protected file',
      message: 'The find filter can select a secret or credential file.',
    };
  }

  return null;
};

const denial = (match: ReadClassification, how: string): Decision =>
  deny(
    'bash-read-protect',
    `Refusing to read a ${match.label} through ${how}. ${match.message} List metadata with \`ls -l\` or \`stat\`, ask the user to paste the value you need, or read a .env.example template.`,
  );

const FIND_FILTER_MATCH: ReadClassification = {
  rule: 'read-env',
  label: 'protected file',
  message: 'The find filter can select a secret or credential file.',
};

const findExecDecision = (command: ShellInvocation): Decision | null =>
  command.head === 'find' &&
  !command.synthetic &&
  innerReaderOfFind(command) &&
  findSelectsProtected(command)
    ? denial(FIND_FILTER_MATCH, '`find -exec`')
    : null;

const xargsDecision = (
  program: ShellProgram,
  command: ShellInvocation,
  checks: PipelineChecks,
): Decision | null => {
  if (!feedsXargs(command) || SAFE_HEADS.has(command.head) || command.pipeline === undefined) {
    return null;
  }

  const { id, index } = command.pipeline;

  const producers = program.invocations.filter(
    (producer) =>
      !producer.synthetic && producer.pipeline?.id === id && producer.pipeline.index < index,
  );

  for (const producer of producers) {
    const found = producerDecision(producer, checks);

    if (found !== null) {
      return denial(found, `\`${producer.head}\` piped into \`xargs ${command.head}\``);
    }
  }

  return null;
};

const pipelineReadDecision = (program: ShellProgram, checks: PipelineChecks): Decision | null => {
  for (const command of program.invocations) {
    const decision = findExecDecision(command) ?? xargsDecision(program, command, checks);

    if (decision !== null) {
      return decision;
    }
  }

  return null;
};

export { pipelineReadDecision };
