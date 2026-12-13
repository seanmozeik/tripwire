import { type EditInput, type WriteInput, isRecord } from './event';

// A file path that a write-capable tool call touches. Edit and write targets
// carry their text so the lazy-code rule can inspect it; a path-only target
// (a delete, a move destination, a notebook) is checked by path alone.
interface PathOnlyTarget {
  readonly file_path: string;
}

type FileWriteTarget = EditInput | WriteInput | PathOnlyTarget;

type InputRecord = Record<string, unknown>;

const PATCH_FILE_HEADER = /^\*\*\* (?<action>Update|Add|Delete) File:[ \t]*(?<file>.+?)[ \t]*\r?$/u;
const PATCH_MOVE_HEADER = /^\*\*\* Move to:[ \t]*(?<file>.+?)[ \t]*\r?$/u;

// Input fields that can hold an apply_patch body, depending on the host.
const PATCH_FIELDS = ['input', 'patch', 'command', 'diff'] as const;

const stringField = (record: InputRecord, key: string): string | undefined => {
  const value = record[key];

  return typeof value === 'string' ? value : undefined;
};

interface PatchFile {
  readonly action: string;
  readonly file: string;
  readonly added: string[];
  moveTo?: string;
}

const patchFiles = (patch: string): { files: PatchFile[]; moves: string[] } => {
  const files: PatchFile[] = [];
  const moves: string[] = [];

  for (const line of patch.split('\n')) {
    const header = PATCH_FILE_HEADER.exec(line)?.groups;
    const move = PATCH_MOVE_HEADER.exec(line)?.groups?.['file'];

    if (header === undefined) {
      if (move !== undefined) {
        moves.push(move);
        const file = files.at(-1);

        if (file !== undefined) {
          file.moveTo = move;
        }
      } else if (line.startsWith('+')) {
        files.at(-1)?.added.push(line.slice(1).replace(/\r$/u, ''));
      }
    } else {
      files.push({ action: header['action'] ?? '', file: header['file'] ?? '', added: [] });
    }
  }

  return { files, moves };
};

// Nested tool inputs need an unambiguous envelope. A missing target must
// never turn a malformed or partially parsed patch into an empty operation.
const checkedPatch = (patch: string): readonly PatchFile[] | null => {
  const lines = patch.replaceAll('\r\n', '\n').trimEnd().split('\n');

  if (lines[0] !== '*** Begin Patch' || lines.at(-1) !== '*** End Patch' || patch.includes('\0')) {
    return null;
  }

  const headers = lines
    .slice(1, -1)
    .filter((line) => line.trimStart().startsWith('***') && line !== '*** End of File');

  const { files, moves } = patchFiles(lines.join('\n'));

  if (
    headers.length !== files.length + moves.length ||
    files.filter((file) => file.moveTo !== undefined).length !== moves.length ||
    files.some(
      (file) =>
        file.file.trim() === '' ||
        (file.moveTo !== undefined && (file.action !== 'Update' || file.moveTo.trim() === '')),
    )
  ) {
    return null;
  }

  return files;
};

const patchTarget = (file: PatchFile): FileWriteTarget => {
  const text = file.added.join('\n');

  if (file.action === 'Add') {
    return { file_path: file.file, content: text };
  }

  return file.action === 'Update'
    ? { file_path: file.file, old_string: '', new_string: text }
    : { file_path: file.file };
};

const patchTargets = (patch: string): FileWriteTarget[] => {
  const { files, moves } = patchFiles(patch);

  return [
    ...files.map((file) => patchTarget(file)),
    ...moves.map((file): FileWriteTarget => ({ file_path: file })),
  ];
};

const editEntries = (input: InputRecord): readonly InputRecord[] => {
  const { edits } = input;

  return Array.isArray(edits) ? edits.filter((edit) => isRecord(edit)) : [];
};

const editTarget = (edit: InputRecord, fallbackPath: string | undefined): FileWriteTarget[] => {
  const file = stringField(edit, 'file_path') ?? fallbackPath;
  const oldString = stringField(edit, 'old_string');
  const newString = stringField(edit, 'new_string');

  if (file === undefined) {
    return [];
  }

  return [
    oldString !== undefined && newString !== undefined
      ? { file_path: file, old_string: oldString, new_string: newString }
      : { file_path: file },
  ];
};

const ownTarget = (input: InputRecord): FileWriteTarget[] => {
  const file = stringField(input, 'file_path');
  const content = stringField(input, 'content');
  const oldString = stringField(input, 'old_string');
  const newString = stringField(input, 'new_string');

  if (file === undefined) {
    return [];
  }

  if (oldString !== undefined && newString !== undefined) {
    return [{ file_path: file, old_string: oldString, new_string: newString }];
  }

  return [content === undefined ? { file_path: file } : { file_path: file, content }];
};

const notebookTarget = (input: InputRecord): FileWriteTarget[] => {
  const file = stringField(input, 'notebook_path');

  return file === undefined ? [] : [{ file_path: file }];
};

const patchFieldTargets = (input: InputRecord): FileWriteTarget[] =>
  PATCH_FIELDS.flatMap((field) => {
    const value = stringField(input, field);

    return value?.includes('*** ') === true ? patchTargets(value) : [];
  });

// Every path a Write, Edit, MultiEdit, NotebookEdit, or apply_patch call can
// change. The shape of the input decides, not the tool name: any input that
// carries `file_path` or `notebook_path` is checked, whatever other fields it
// holds.
const fileWriteTargets = (input: unknown): readonly FileWriteTarget[] => {
  if (typeof input === 'string') {
    return patchTargets(input);
  }

  if (!isRecord(input)) {
    return [];
  }

  const fallbackPath = stringField(input, 'file_path');

  return [
    ...ownTarget(input),
    ...notebookTarget(input),
    ...editEntries(input).flatMap((edit) => editTarget(edit, fallbackPath)),
    ...patchFieldTargets(input),
  ];
};

export type { FileWriteTarget, PathOnlyTarget };

export { checkedPatch, fileWriteTargets };
