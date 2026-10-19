import type { ShellInvocation } from '../types';
import { type OpaqueVerdict, refuse } from './verdict';

// `vim -es -c '!cmd'` and `ex` read ex commands that can shell out. Script files
// (`-S`, `-s`) are refused too, because they hold such commands.

const EDITOR_HEADS: ReadonlySet<string> = new Set([
  'vim',
  'vi',
  'nvim',
  'view',
  'gvim',
  'ex',
  'rvim',
  'vimdiff',
]);

const EX_RISK =
  /!|\bsystem\b|\bterm(?:inal)?\b|\bpy(?:thon)?3?(?:do|file)?\b|\blua(?:do|file)?\b|\bperl(?:do|file)?\b|\bruby(?:do|file)?\b|\bso(?:urce)?\b|\bsilent\b|\bexe(?:cute)?\b|\bnorm(?:al)?\b|\bsav(?:eas)?\b|\bw(?:rite)?\s+\S|\bcall\b|\blet\b|\bset\s+(?:sh|shell)/u;

const COMMAND_OPTIONS: ReadonlySet<string> = new Set(['-c', '--cmd']);

const VALUE_OPTIONS: ReadonlySet<string> = new Set([
  '-c',
  '--cmd',
  '-S',
  '-u',
  '-s',
  '-i',
  '-w',
  '-W',
]);

const SCRIPT_OPTIONS: ReadonlySet<string> = new Set(['-S', '-s']);

const ADVICE = 'Edit files with sed, or write a script file for the editor and review it.';

const computedEditor = (head: string): OpaqueVerdict =>
  refuse(
    'opaque-editor-command',
    `\`${head}\` has a command or option computed at runtime. ${ADVICE}`,
  );

const exCommandText = (value: string, next: string): string | null => {
  if (COMMAND_OPTIONS.has(value) || SCRIPT_OPTIONS.has(value)) {
    return next;
  }

  return value.startsWith('+') ? value.slice(1) : null;
};

const editorVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  for (let index = 1; index < seg.words.length; index += 1) {
    const word = seg.words[index];

    if (word?.kind !== 'literal') {
      return computedEditor(seg.head);
    }

    const { value } = word;
    const text = exCommandText(value, seg.words[index + 1]?.value ?? '');

    if (text !== null && (SCRIPT_OPTIONS.has(value) || EX_RISK.test(text))) {
      return refuse(
        'opaque-editor-command',
        `\`${seg.head}\` ${value} runs ex commands that can shell out (\`!cmd\`, \`:r !\`, \`system()\`) or load scripts. ${ADVICE}`,
      );
    }

    index += VALUE_OPTIONS.has(value) ? 1 : 0;
  }

  return null;
};

const hasBang = (seg: ShellInvocation): boolean =>
  seg.redirects.some((redirect) => {
    const body = redirect.heredoc?.content ?? (redirect.op === '<<<' ? redirect.target.value : '');

    return body.includes('!');
  });

// `ed` and `ex` read commands from standard input, where `!cmd` runs a shell command.
const lineEditorVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const fedByPipe = seg.pipeline !== undefined && seg.pipeline.index > 0;

  if (fedByPipe || hasBang(seg)) {
    return refuse(
      'opaque-editor-command',
      `\`${seg.head}\` reads its commands from standard input, where \`!cmd\` runs a shell command and Tripwire cannot inspect piped text. Use sed, or write a script file for the editor and review it.`,
    );
  }

  return seg.head === 'ed' ? null : editorVerdict(seg);
};

const isEditor = (head: string): boolean => EDITOR_HEADS.has(head);

export { editorVerdict, isEditor, lineEditorVerdict };
