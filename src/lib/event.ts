import { Schema } from 'effect';

const HookEvent = Schema.Struct({
  hook_event_name: Schema.String,
  tool_name: Schema.optional(Schema.String),
  tool_input: Schema.optional(Schema.Unknown),
  tool_response: Schema.optional(Schema.Unknown),
  cwd: Schema.optional(Schema.String),
  session_id: Schema.optional(Schema.String),
  // Codex extension: present on every PreToolUse / PostToolUse event.
  turn_id: Schema.optional(Schema.String),
  tool_use_id: Schema.optional(Schema.String),
});

type HookEventType = typeof HookEvent.Type;

type ResolvedHookEvent = Omit<HookEventType, 'cwd'> & { readonly cwd: string | null };

const resolveHookEvent = (event: HookEventType): ResolvedHookEvent => ({
  ...event,
  cwd: event.cwd ?? process.cwd(),
});

interface BashInput {
  readonly command: string;
}

interface EditInput {
  readonly file_path: string;
  readonly old_string: string;
  readonly new_string: string;
}

interface WriteInput {
  readonly file_path: string;
  readonly content: string;
}

interface ReadInput {
  readonly file_path: string;
}

// PostToolUse `tool_response` shape varies by tool. Bash returns
// Stdout/stderr/interrupted; Read returns content; others vary. We extract
// Any string-ish payload we can find for scanning purposes.
interface BashResponse {
  readonly stdout?: string;
  readonly stderr?: string;
  readonly interrupted?: boolean;
}

interface ReadResponse {
  readonly content?: string;
  readonly file?: { readonly content?: string };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isBashInput = (x: unknown): x is BashInput => isRecord(x) && typeof x['command'] === 'string';

const CodeInputSchema = Schema.Union([Schema.String, Schema.Struct({ code: Schema.String })]);

const ExecInputSchema = Schema.Struct({
  cmd: Schema.String,
  workdir: Schema.optional(Schema.String),
});

const decodeCodeInput = Schema.decodeUnknownOption(CodeInputSchema);
const decodeExecInput = Schema.decodeUnknownOption(ExecInputSchema);

const isEditInput = (x: unknown): x is EditInput =>
  isRecord(x) &&
  typeof x['file_path'] === 'string' &&
  typeof x['old_string'] === 'string' &&
  typeof x['new_string'] === 'string';

const isWriteInput = (x: unknown): x is WriteInput =>
  isRecord(x) && typeof x['file_path'] === 'string' && typeof x['content'] === 'string';

const isReadInput = (x: unknown): x is ReadInput =>
  isRecord(x) && typeof x['file_path'] === 'string';

// Leaves shorter than this cannot hold a credential worth scanning.
const MIN_LEAF_CHARS = 16;
const MAX_LEAVES = 2000;
const MAX_DEPTH = 12;

// Every string leaf of a JSON value above the length floor: text blocks, match
// lists, file lists, nested results. Keys are not scanned.
const stringLeaves = (value: unknown): string[] => {
  const leaves: string[] = [];

  const visit = (node: unknown, depth: number): void => {
    if (leaves.length >= MAX_LEAVES || depth > MAX_DEPTH) {
      return;
    }

    if (typeof node === 'string') {
      if (node.length > MIN_LEAF_CHARS) {
        leaves.push(node);
      }

      return;
    }

    if (Array.isArray(node)) {
      const items: readonly unknown[] = node;

      for (const item of items) {
        visit(item, depth + 1);
      }

      return;
    }

    if (isRecord(node)) {
      for (const item of Object.values(node)) {
        visit(item, depth + 1);
      }
    }
  };

  visit(value, 0);

  return leaves;
};

// Extract the string payload of a tool_response for secret scanning. Bash
// returns stdout and stderr and Read returns content. Every other tool (Grep,
// Glob, Task, MCP results, WebSearch, WebFetch, notebook cells) has its string
// leaves joined, so no response shape escapes the scan.
const extractResponseText = (toolName: string, response: unknown): string => {
  if (typeof response === 'string') {
    return response;
  }

  if (!isRecord(response)) {
    return Array.isArray(response) ? stringLeaves(response).join('\n') : '';
  }

  if (toolName === 'Bash') {
    const stdout = typeof response['stdout'] === 'string' ? response['stdout'] : '';
    const stderr = typeof response['stderr'] === 'string' ? response['stderr'] : '';
    const text = [stdout, stderr].filter((part) => part.length > 0).join('\n');

    return text.length > 0 ? text : stringLeaves(response).join('\n');
  }

  if (toolName === 'Read') {
    if (typeof response['content'] === 'string') {
      return response['content'];
    }

    const { file } = response;

    if (isRecord(file) && typeof file['content'] === 'string') {
      return file['content'];
    }
  }

  return stringLeaves(response).join('\n');
};

export type {
  ResolvedHookEvent,
  BashInput,
  BashResponse,
  EditInput,
  HookEventType as HookEvent,
  ReadInput,
  ReadResponse,
  WriteInput,
};

export {
  HookEvent as HookEventSchema,
  resolveHookEvent,
  extractResponseText,
  isBashInput,
  isEditInput,
  isRecord,
  isReadInput,
  isWriteInput,
  decodeCodeInput,
  decodeExecInput,
};
