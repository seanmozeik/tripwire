import { statSync } from 'node:fs';
import path from 'node:path';

import type { ShellInvocation } from '../lib/bash';
import { allow, deny, merge, type Decision } from '../lib/decision';
import { resolvePhysicalPath } from '../lib/path-physical';
import { checkBulkCopySource } from './bulk-copy';
import { pathProtect } from './path-protect';
import { readProtect } from './read-protect';
import { checkShellWritePath } from './shell-write';
import { EMPTY_LINKS, type LinkContext } from './write/link-context';

const isRsyncInlineOption = (value: string): boolean =>
  value.startsWith('--exclude=') ||
  value.startsWith('--include=') ||
  value === '--from0' ||
  ['--archive', '--recursive', '--verbose', '--dry-run'].includes(value);

interface TransferOperands {
  readonly operands: string[];
  /** Files that the command reads to learn its sources, such as `rsync --files-from`. */
  readonly listFiles: string[];
}

type OptionEffect = 'takes-value' | 'none' | { readonly listFile: string };

const transferOption = (head: string, value: string): OptionEffect | null => {
  if (head === 'rsync') {
    if (['--exclude', '--include'].includes(value)) {
      return 'takes-value';
    }

    if (isRsyncInlineOption(value)) {
      // Pattern options do not add sources, destinations, or external files.
      return 'none';
    }

    if (value.startsWith('--files-from=')) {
      const listFile = value.slice('--files-from='.length);

      // `-` and remote lists read data that the hook cannot inspect.
      return listFile === '' || listFile === '-' || listFile.includes(':') ? null : { listFile };
    }

    return /^-[avzRrptlHn]+$/u.test(value) ? 'none' : null;
  }

  if (head === 'install' && ['-m', '-o', '-g'].includes(value)) {
    return 'takes-value';
  }

  return /^-[RrpfinsvLHP]+$/u.test(value) ? 'none' : null;
};

const transferOperands = (command: ShellInvocation): TransferOperands | null => {
  let options = true;
  let optionValue = false;
  const operands: string[] = [];
  const listFiles: string[] = [];

  for (const word of command.words.slice(1)) {
    if (word.kind !== 'literal' && !(word.kind === 'trusted-temp-path' && word.quoted)) {
      return null;
    }

    if (optionValue) {
      optionValue = false;
    } else if (options && word.value === '--') {
      options = false;
    } else if (options && word.value.startsWith('-')) {
      const effect = transferOption(command.head, word.value);

      if (effect === null) {
        return null;
      }

      if (effect === 'takes-value') {
        optionValue = true;
      } else if (effect !== 'none') {
        listFiles.push(effect.listFile);
      }
    } else {
      operands.push(word.value);
    }
  }

  return optionValue ? null : { operands, listFiles };
};

const fileTransfer = (command: ShellInvocation, links: LinkContext = EMPTY_LINKS): Decision => {
  const parsed = transferOperands(command);

  if (
    parsed === null ||
    (command.head === 'rsync' && parsed.operands.some((operand) => operand.includes(':')))
  ) {
    return deny(
      'redirect-dynamic-target',
      'File transfer operands or options are not inspected. Use literal local source and destination paths with simple options.',
    );
  }

  const { listFiles, operands } = parsed;

  const decisions = [
    transferDecision(
      command.head,
      operands.slice(0, -1),
      operands.at(-1),
      command.cwd,
      command.home,
      links,
    ),
  ];

  for (const listFile of listFiles) {
    const input = resolvePhysicalPath(listFile, command.cwd);

    decisions.push(
      input === null
        ? deny(
            'redirect-dynamic-target',
            'File transfer list file is unresolved. Use an absolute path.',
          )
        : readProtect({ file_path: input }),
    );
  }

  return merge(decisions);
};

const transferDecision = (
  command: string,
  sources: readonly string[],
  destination: string | undefined,
  cwd: string | null,
  home?: string,
  links: LinkContext = EMPTY_LINKS,
): Decision => {
  const operands = destination === undefined ? sources : [...sources, destination];

  if (cwd === null && operands.some((operand) => !path.isAbsolute(operand))) {
    return deny(
      'redirect-dynamic-target',
      'File transfer working directory is unresolved. Use absolute paths.',
    );
  }

  if (destination === undefined) {
    return merge([]);
  }

  const target = resolvePhysicalPath(destination, cwd);

  if (target === null) {
    return deny(
      'redirect-dynamic-target',
      'File transfer destination is unresolved. Use an absolute path.',
    );
  }

  let directory = destination.endsWith('/');

  try {
    directory ||= statSync(target).isDirectory();
  } catch {
    /* New destination. */
  }

  const decisions: Decision[] = [pathProtect({ file_path: target, content: '' })];

  for (const source of sources) {
    const input = resolvePhysicalPath(source, cwd);

    if (input === null) {
      return deny(
        'redirect-dynamic-target',
        'File transfer source is unresolved. Use an absolute path.',
      );
    }

    decisions.push(checkBulkCopySource(input, home) ?? allow('file-transfer'));

    if (command === 'mv') {
      decisions.push(pathProtect({ file_path: input, content: '' }));
    }

    if (directory) {
      decisions.push(
        pathProtect({ file_path: path.join(target, path.basename(source)), content: '' }),
      );
    }
  }

  const protectedTarget = checkShellWritePath(target, links);

  return merge(protectedTarget === null ? decisions : [...decisions, protectedTarget]);
};

export { fileTransfer, transferDecision };
