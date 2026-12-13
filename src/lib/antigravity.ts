import { hostDirectory } from './command-directory';
import type { HookEvent } from './event';

type JsonRecord = Record<string, unknown>;

const isRecord = (value: unknown): value is JsonRecord =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const stringField = (value: JsonRecord, ...names: readonly string[]): string | undefined => {
  for (const name of names) {
    const candidate = value[name];

    if (typeof candidate === 'string') {
      return candidate;
    }
  }

  return undefined;
};

const workspaceDirectory = (value: unknown): string | undefined => {
  if (!Array.isArray(value) || value.length === 0) {
    return undefined;
  }

  return value.length === 1 ? hostDirectory(value[0]) : '';
};

const normalizeAntigravityToolName = (name: string): string => {
  const normalized = name.toLowerCase();

  if (normalized === 'run_command' || normalized === 'bash' || normalized === 'shell') {
    return 'Bash';
  }

  if (normalized === 'read_file' || normalized === 'view_file' || normalized === 'read') {
    return 'Read';
  }

  if (normalized === 'write_file' || normalized === 'write_to_file' || normalized === 'write') {
    return 'Write';
  }

  if (
    normalized === 'edit_file' ||
    normalized === 'replace_file_content' ||
    normalized === 'multi_replace_file_content' ||
    normalized === 'edit'
  ) {
    return 'Edit';
  }

  return name;
};

const normalizeEditEntries = (rawEdits: unknown): JsonRecord[] | undefined => {
  if (!Array.isArray(rawEdits)) {
    return undefined;
  }

  const normalized: JsonRecord[] = [];

  for (const entry of rawEdits) {
    if (isRecord(entry)) {
      const oldString = stringField(entry, 'Target', 'TargetContent', 'old_string', 'oldString');

      const newString = stringField(
        entry,
        'Replacement',
        'ReplacementContent',
        'new_string',
        'newString',
      );

      normalized.push({
        ...entry,
        ...(oldString !== undefined && { old_string: oldString }),
        ...(newString !== undefined && { new_string: newString }),
      });
    }
  }

  return normalized;
};

const normalizeAntigravityArgs = (tool: string, args: unknown) => {
  if (!isRecord(args)) {
    return args;
  }

  if (tool === 'Bash') {
    const command = stringField(args, 'CommandLine', 'command', 'cmd');

    return command === undefined ? args : { ...args, command };
  }

  const filePath = stringField(
    args,
    'Path',
    'TargetFile',
    'AbsolutePath',
    'file_path',
    'filePath',
    'path',
  );

  if (tool === 'Read') {
    return filePath === undefined ? args : { ...args, file_path: filePath };
  }

  if (tool === 'Write') {
    const content = stringField(args, 'Content', 'CodeContent', 'content');

    return {
      ...args,
      ...(filePath !== undefined && { file_path: filePath }),
      ...(content !== undefined && { content }),
    };
  }

  if (tool === 'Edit') {
    const edits = normalizeEditEntries(args['Edits'] ?? args['ReplacementChunks'] ?? args['edits']);
    const oldString = stringField(args, 'Target', 'TargetContent', 'old_string', 'oldString');

    const newString = stringField(
      args,
      'Replacement',
      'ReplacementContent',
      'new_string',
      'newString',
    );

    return {
      ...args,
      ...(filePath !== undefined && { file_path: filePath }),
      ...(edits !== undefined && { edits }),
      ...(oldString !== undefined && { old_string: oldString }),
      ...(newString !== undefined && { new_string: newString }),
    };
  }

  return args;
};

const isAntigravityPayload = (raw: JsonRecord): boolean =>
  typeof raw['hookEventName'] === 'string' && isRecord(raw['toolCall']);

const normalizeAntigravityEvent = (
  raw: JsonRecord,
): { readonly event: HookEvent; readonly post: boolean } => {
  const rawEventName = stringField(raw, 'hookEventName') ?? 'PreToolUse';
  const post = rawEventName === 'PostToolUse';
  const toolCall = isRecord(raw['toolCall']) ? raw['toolCall'] : undefined;
  const rawToolName = toolCall === undefined ? undefined : stringField(toolCall, 'name');
  const tool = rawToolName === undefined ? '' : normalizeAntigravityToolName(rawToolName);

  const input =
    toolCall === undefined ? undefined : normalizeAntigravityArgs(tool, toolCall['args']);

  const declared =
    tool === 'Bash' && isRecord(input)
      ? hostDirectory(raw['cwd'], input['Cwd'], input['WorkingDirectory'])
      : stringField(raw, 'cwd');

  const cwd = declared ?? workspaceDirectory(raw['workspacePaths']);
  const sessionId = stringField(raw, 'conversationId', 'sessionId', 'session_id');
  const toolUseId = toolCall === undefined ? undefined : stringField(toolCall, 'id');

  const event: HookEvent = {
    hook_event_name: post ? 'PostToolUse' : 'PreToolUse',
    ...(tool.length > 0 && { tool_name: tool }),
    ...(input !== undefined && { tool_input: input }),
    ...(cwd !== undefined && { cwd }),
    ...(sessionId !== undefined && { session_id: sessionId }),
    ...(toolUseId !== undefined && { tool_use_id: toolUseId }),
  };

  return { event, post };
};

export { isAntigravityPayload, normalizeAntigravityEvent, normalizeAntigravityToolName };
