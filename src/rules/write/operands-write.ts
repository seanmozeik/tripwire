import path from 'node:path';

import type { ShellInvocation, ShellWord } from '../../lib/bash';
import { deny, type Decision } from '../../lib/decision';
import { resolvePhysicalPath } from '../../lib/path-physical';
import { scriptFileOperands } from '../shell-read-operands';
import { checkShellWritePath } from '../shell-write';
import { parseTarArguments } from '../tar-arguments';
import { linkMode, linkPairs, type LinkContext } from './link-context';
import { hasLongOption, hasShortOption, operandWords, optionValues } from './option-words';
import { checkWriteWord } from './word';

// Commands other than redirects, `tee`, `cp`, and `mv` that write or remove a named file. Each
// extractor returns the words the command writes; the shared write check then decides. A word
// whose value is unknown is skipped here: only literal and resolved operands are inspected.

type Extractor = (seg: ShellInvocation) => readonly ShellWord[];

const pseudo = (word: ShellWord, value: string): ShellWord => ({
  ...word,
  value,
  source: value,
  kind: word.kind === 'dynamic' ? 'dynamic' : 'literal',
});

const rest = (seg: ShellInvocation): readonly ShellWord[] => seg.words.slice(1);

const operandsOf =
  (valueShort = '', valueLong: readonly string[] = [], skip = 0): Extractor =>
  (seg) =>
    operandWords(rest(seg), { valueShort, valueLong }).slice(skip);

const IN_PLACE_PERL = /^-(?![MmIdxCDV])[A-Za-z0-9]*i/u;

const sedFiles: Extractor = (seg) =>
  hasShortOption(rest(seg), 'iI') || hasLongOption(rest(seg), ['--in-place'])
    ? scriptFileOperands(seg)
    : [];

const perlFiles: Extractor = (seg) =>
  rest(seg).some((word) => IN_PLACE_PERL.test(word.value)) ? scriptFileOperands(seg) : [];

const awkFiles: Extractor = (seg) =>
  optionValues(rest(seg), 'i', ['--include']).some((word) => word.value === 'inplace')
    ? scriptFileOperands(seg)
    : [];

const editorFiles: Extractor = (seg) =>
  operandWords(rest(seg), { valueShort: 'pcSuiTUwW' }).filter(
    (word) => !word.value.startsWith('+'),
  );

const scriptedEditorFiles: Extractor = (seg) =>
  hasShortOption(rest(seg), 's') ? editorFiles(seg) : [];

const xattrFiles: Extractor = (seg) => {
  const words = rest(seg);
  const operands = operandWords(words);

  if (hasShortOption(words, 'w')) {
    return operands.slice(2);
  }

  if (hasShortOption(words, 'd')) {
    return operands.slice(1);
  }

  return hasShortOption(words, 'c') ? operands : [];
};

const dashValues = (
  words: readonly ShellWord[],
  names: readonly string[],
): readonly ShellWord[] => {
  const nameSet = new Set(names);

  return words.flatMap((word, index) => {
    const next = words[index + 1];

    return nameSet.has(word.value) && next !== undefined ? [next] : [];
  });
};

const CURL_VALUE_SHORT = 'AbcCdDeEFHKmoPQrtTuUwxXyYz';

const urlName = (url: string): string | null => {
  const withoutQuery = url.replace(/[?#].*$/u, '');
  const name = withoutQuery.slice(withoutQuery.lastIndexOf('/') + 1);

  return name === '' || !/^[a-z][a-z0-9+.-]*:\/\//iu.test(url) ? null : name;
};

const intoDirectory = (directory: string | undefined, name: ShellWord): ShellWord =>
  directory === undefined || path.isAbsolute(name.value)
    ? name
    : pseudo(name, path.join(directory, name.value));

const downloadFiles = (
  names: { readonly output: readonly ShellWord[]; readonly directory: string | undefined },
  remoteName: boolean,
  operands: readonly ShellWord[],
): readonly ShellWord[] => {
  const files = names.output.map((word) => intoDirectory(names.directory, word));

  if (remoteName) {
    for (const operand of operands) {
      const name = operand.kind === 'literal' ? urlName(operand.value) : null;

      if (name !== null) {
        files.push(intoDirectory(names.directory ?? '.', pseudo(operand, name)));
      }
    }
  }

  return files;
};

const curlFiles: Extractor = (seg) => {
  const words = rest(seg);
  const [directory] = optionValues(words, '', ['--output-dir']);

  const output = [
    ...optionValues(words, 'oDc', [
      '--output',
      '--dump-header',
      '--cookie-jar',
      '--trace',
      '--trace-ascii',
      '--stderr',
    ]),
  ];

  const remoteName = hasShortOption(words, 'O') || hasLongOption(words, ['--remote-name']);

  return downloadFiles(
    { output, directory: directory?.value },
    remoteName,
    operandWords(words, { valueShort: CURL_VALUE_SHORT, valueLong: ['--output-dir', '--output'] }),
  );
};

const wgetFiles: Extractor = (seg) => {
  const words = rest(seg);
  const [directory] = optionValues(words, 'P', ['--directory-prefix']);
  const documents = optionValues(words, 'O', ['--output-document']);
  const logs = optionValues(words, 'ao', ['--output-file', '--append-output']);

  const operands = operandWords(words, {
    valueShort: 'POaoeiUtTwQ',
    valueLong: ['--directory-prefix', '--output-document'],
  });

  return [
    ...documents,
    ...logs,
    ...downloadFiles({ output: [], directory: directory?.value }, documents.length === 0, operands),
  ];
};

const lastOf =
  (extractor: Extractor): Extractor =>
  (seg) => {
    const all = extractor(seg);
    const last = all.at(-1);

    return all.length >= 2 && last !== undefined ? [last] : [];
  };

const zipFiles: Extractor = (seg) => {
  const words = rest(seg);
  const [archive] = operandWords(words, { valueShort: 'bOtTnP', valueLong: ['--output-file'] });

  return [
    ...(archive === undefined ? [] : [archive, pseudo(archive, `${archive.value}.zip`)]),
    ...optionValues(words, 'O', ['--output-file']),
  ];
};

const splitFiles: Extractor = (seg) => {
  const [, prefix] = operandWords(rest(seg), {
    valueShort: 'abClnu',
    valueLong: ['--suffix-length'],
  });

  return prefix === undefined ? [] : [prefix, pseudo(prefix, `${prefix.value}aa`)];
};

const xxdFiles: Extractor = (seg) =>
  hasShortOption(rest(seg), 'r')
    ? operandWords(rest(seg), { valueShort: 'cglso' }).slice(1, 2)
    : [];

const sshKeygenFiles: Extractor = (seg) =>
  optionValues(rest(seg), 'f', []).flatMap((word) => [word, pseudo(word, `${word.value}.pub`)]);

const headWord = (seg: ShellInvocation): ShellWord =>
  seg.words[0] ?? {
    source: seg.head,
    value: seg.head,
    kind: 'literal',
    range: seg.range,
    quoted: false,
  };

const currentDirectory = (seg: ShellInvocation): readonly ShellWord[] =>
  seg.cwd === null ? [] : [pseudo(headWord(seg), seg.cwd)];

const extractionTargets: Extractor = (seg) => {
  const state = parseTarArguments(rest(seg));
  const [first] = seg.args;

  const extracting =
    seg.flags.some((flag) => /^-[A-Za-z]*[xr]|^--(?:extract|get|append)/u.test(flag)) ||
    (first !== undefined && /^[A-Za-z]*[xr][A-Za-z]*$/u.test(first));

  if (!extracting) {
    return [];
  }

  return state.directory === null
    ? currentDirectory(seg)
    : [pseudo(headWord(seg), state.directory)];
};

const unzipTargets: Extractor = (seg) => {
  const [destination] = optionValues(rest(seg), 'd', []);

  return destination === undefined ? currentDirectory(seg) : [destination];
};

const mknodFiles: Extractor = (seg) =>
  operandWords(rest(seg), { valueShort: 'm', valueLong: ['--mode'] }).slice(0, 1);

const GIT_GLOBAL_VALUES = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace']);

// `git add -f` stages an ignored file, and `git update-index` stages any path. Either one can put a
// protected file into a commit.
const gitFiles: Extractor = (seg) => {
  const words = rest(seg);
  let index = 0;

  while (index < words.length && (words[index]?.value ?? '').startsWith('-')) {
    index += GIT_GLOBAL_VALUES.has(words[index]?.value ?? '') ? 2 : 1;
  }

  const subcommand = words[index]?.value;
  const after = words.slice(index + 1);

  if (subcommand === 'add') {
    return hasShortOption(after, 'f') || hasLongOption(after, ['--force'])
      ? operandWords(after)
      : [];
  }

  if (subcommand !== 'update-index') {
    return [];
  }

  const cached = optionValues(after, '', ['--cacheinfo']).map((word) =>
    pseudo(word, word.value.split(',').at(-1) ?? ''),
  );

  return [...operandWords(after), ...cached];
};

const EXTRACTORS: Readonly<Record<string, Extractor>> = {
  sed: sedFiles,
  perl: perlFiles,
  awk: awkFiles,
  ed: editorFiles,
  red: editorFiles,
  ex: editorFiles,
  vi: scriptedEditorFiles,
  vim: scriptedEditorFiles,
  nvim: scriptedEditorFiles,
  view: scriptedEditorFiles,
  truncate: operandsOf('sr', ['--size', '--reference', '--io-blocks']),
  shred: operandsOf('ns', ['--iterations', '--size', '--random-source']),
  srm: operandsOf(),
  touch: operandsOf('tdrAT', ['--date', '--reference', '--time']),
  unlink: operandsOf(),
  trash: operandsOf(),
  rm: operandsOf(),
  rmdir: operandsOf(),
  mkdir: operandsOf('m', ['--mode']),
  mkfifo: operandsOf('m', ['--mode']),
  mknod: mknodFiles,
  chflags: operandsOf('', [], 1),
  chown: operandsOf('', ['--reference'], 1),
  chgrp: operandsOf('', ['--reference'], 1),
  setfacl: operandsOf('mMxX', []),
  xattr: xattrFiles,
  curl: curlFiles,
  wget: wgetFiles,
  ditto: lastOf(operandsOf()),
  pax: lastOf(operandsOf('rwsp')),
  zip: zipFiles,
  sort: (seg) => optionValues(rest(seg), 'o', ['--output']),
  split: splitFiles,
  xxd: xxdFiles,
  openssl: (seg) => dashValues(rest(seg), ['-out', '-keyout']),
  gpg: (seg) => optionValues(rest(seg), 'o', ['--output']),
  'ssh-keygen': sshKeygenFiles,
  git: gitFiles,
  tar: extractionTargets,
  bsdtar: extractionTargets,
  unzip: unzipTargets,
};

const writeWords = (seg: ShellInvocation): readonly ShellWord[] =>
  EXTRACTORS[seg.head]?.(seg) ?? [];

/** Deny when a command writes, truncates, removes, or relabels a protected path. */
const shellWriteOperandsDecision = (seg: ShellInvocation, links: LinkContext): Decision | null => {
  for (const word of writeWords(seg)) {
    if (word.value !== '' && !word.value.startsWith('-')) {
      const decision = checkWriteWord(word, seg.cwd, { links, lenient: true });

      if (decision !== null) {
        return decision;
      }
    }
  }

  return null;
};

// A link or hard link to a protected file is a second name for it. Writes through the new name are
// not visible to the path rules until the link exists, so creating one is refused outright.
// `.env` links stay allowed: monorepos share one `.env` and reads follow the link.
const SHARED_SECRET_RULES: ReadonlySet<string> = new Set(['redirect-env', 'redirect-dev-vars']);

const linkSourceDecision = (seg: ShellInvocation): Decision | null => {
  const mode = linkMode(seg);

  if (mode === null) {
    return null;
  }

  for (const { target } of linkPairs(seg, mode === 'symbolic').pairs) {
    const physical = resolvePhysicalPath(target, null) ?? target;
    const protectedTarget = [target, physical].map((candidate) => checkShellWritePath(candidate));

    for (const decision of protectedTarget) {
      if (decision !== null && !SHARED_SECRET_RULES.has(decision.rule)) {
        return deny(
          decision.rule,
          `Refusing to link to a protected path (${target}). A link is a second name for the file, so writes through it change the original. ${decision.message}`,
        );
      }
    }
  }

  return null;
};

export { linkSourceDecision, shellWriteOperandsDecision, writeWords };
