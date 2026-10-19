import type { ShellInvocation, ShellWord } from '../types';
import { perlCode } from './perl-program';
import { rubyCode } from './ruby-program';
import { INLINE_ADVICE, type OpaqueVerdict, refuse } from './verdict';

// Interpreters with a code flag (`-e`, `-r`, `--eval`). The code word is read
// as text and judged by a denylist of exec, process, file and loader constructs
// plus the dynamic-dispatch spellings that hide them.

interface InlineLanguage {
  readonly name: string;
  /** Letters that carry code, as in `-e`. */
  readonly code: ReadonlySet<string>;
  /** Letters whose value is the rest of the cluster, or the next word when the cluster ends. */
  readonly separate: ReadonlySet<string>;
  /** Letters whose value is the rest of the cluster only. */
  readonly attached: ReadonlySet<string>;
  readonly longCode: readonly string[];
  readonly dangerous: RegExp;
  /** Reduces the code to what the denylist should read, or null when it cannot be read. */
  readonly prepare?: ((code: string) => string | null) | undefined;
}

const PERL_RISK =
  /\b(?:system|exec|qx|readpipe|fork|syscall|open|sysopen|opendir|unlink|rmdir|rename|mkdir|chmod|chown|symlink|link|truncate|eval|require|do|glob|kill|exit)\b|`|[&$@%*]\{|\$\$\w|&\$|::\w+\s*\(|\bsub\s*\{/u;

const RUBY_RISK =
  /\b(?:system|exec|spawn|popen|popen3|fork|eval|instance_eval|class_eval|module_eval|require|require_relative|load|send|public_send|__send__|method|const_get|define_method|open|syscall|trap|abort|exit!?|at_exit|binding|ObjectSpace|Kernel|FileUtils|Open3|PTY|Process|IO|Dir|File|Pathname|Tempfile|Socket|TCPSocket|Net|URI|Gem)\b|`|%x/u;

const LUA_RISK =
  /\b(?:os|io|package|debug|load|loadstring|loadfile|dofile|require|setmetatable|getmetatable|rawget|_G|_ENV)\b/u;

const PHP_RISK =
  /\b(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec|pcntl_fork|eval|assert|file_put_contents|file_get_contents|fwrite|fputs|fopen|readfile|file|unlink|rmdir|rename|copy|mkdir|chmod|chown|symlink|link|touch|include|include_once|require|require_once|call_user_func|call_user_func_array|create_function|mail|putenv|ini_set|dl|extract|unserialize|preg_replace_callback|array_map|array_walk|array_filter|usort|uasort|uksort|curl_exec|stream_socket_client|fsockopen|socket_create)\b|`|\$\w+\s*\(|\$\{|\$\$/u;

const JULIA_RISK =
  /\b(?:run|read|readchomp|open|write|rm|mv|cp|mkdir|symlink|chmod|touch|ccall|include|eval|evalfile|download|Sys|Base|Libc|Pkg|Cmd|pipeline|spawn|success|exec|ENV|import|using)\b|`|@eval|@ccall/u;

const R_RISK =
  /\b(?:system|system2|shell|pipe|file|unlink|writeLines|write|sink|source|eval|parse|do\.call|download\.file|url|socketConnection|library|require|loadNamespace|requireNamespace|processx|callr|sys|Recall|get|match\.fun|readline|cat|save|saveRDS|dump|setwd|unix)\b|\bSys\.\w+|\bfile\.\w+|\bdir\.\w+|\bwrite\.\w+|`/u;

const EMACS_RISK =
  /\b(?:shell-command|shell-command-to-string|call-process|call-process-region|start-process|start-file-process|process-lines|make-process|async-shell-command|delete-file|delete-directory|write-region|write-file|rename-file|copy-file|make-directory|load|load-file|require|eval|funcall|apply|url-retrieve|url-copy-file|compile|grep|term|eshell|dired-do-shell-command|set-file-modes)\b/u;

const ELIXIR_RISK =
  /\b(?:System|Port|File|IO|Code|Mix|Node|Application|Module|Kernel|spawn|apply|cmd|rm_rf)\b|:(?:os|erlang|file|code|init|inet|gen_tcp)\b/u;

interface LanguageExtras {
  readonly longCode?: readonly string[];
  readonly prepare?: (code: string) => string | null;
}

const language = (
  name: string,
  code: string,
  separate: string,
  attached: string,
  dangerous: RegExp,
  extras: LanguageExtras = {},
): [string, InlineLanguage] => [
  name,
  {
    name,
    code: new Set(code),
    separate: new Set(separate),
    attached: new Set(attached),
    longCode: extras.longCode ?? [],
    dangerous,
    prepare: extras.prepare,
  },
];

const LANGUAGES: ReadonlyMap<string, InlineLanguage> = new Map([
  language('perl', 'eE', 'I', 'iMmFdDxCVlA0', PERL_RISK, { prepare: perlCode }),
  language('ruby', 'e', 'rIC', 'iFEKWx0l', RUBY_RISK, { prepare: rubyCode }),
  language('lua', 'e', 'l', '', LUA_RISK),
  language('luajit', 'e', 'l', '', LUA_RISK),
  language('php', 'rRBE', 'cdfzn', '', PHP_RISK),
  language('julia', 'eE', 'pJtCLiHM', '', JULIA_RISK, { longCode: ['--eval', '--print'] }),
  language('Rscript', 'e', '', '', R_RISK),
  language('R', 'e', '', '', R_RISK),
  language('emacs', '', 'lfLq', '', EMACS_RISK, {
    longCode: ['--eval', '--execute', '--funcall', '--load', '--script'],
  }),
  language('elixir', 'e', 'rp', '', ELIXIR_RISK),
]);

interface CodeScan {
  readonly code: readonly ShellWord[];
  readonly computed: boolean;
  readonly index: number;
}

const isLiteral = (word: ShellWord | undefined): word is ShellWord => word?.kind === 'literal';

const withValue = (word: ShellWord, value: string): ShellWord => ({ ...word, value });

// Reads one `-abc` cluster. A code letter takes the rest of the cluster or the
// next word as code; a value letter takes the same text but it is not code.
const scanCluster = (
  words: readonly ShellWord[],
  start: number,
  spec: InlineLanguage,
): CodeScan => {
  const word = words[start];

  if (word === undefined) {
    return { code: [], computed: false, index: start };
  }

  const text = word.value;

  for (let position = 1; position < text.length; position += 1) {
    const letter = text.charAt(position);
    const rest = text.slice(position + 1);
    const takesNext = rest === '';

    if (spec.code.has(letter)) {
      const value = takesNext ? words[start + 1] : withValue(word, rest);

      return {
        code: isLiteral(value) ? [value] : [],
        computed: !isLiteral(value),
        index: start + (takesNext ? 1 : 0),
      };
    }

    if (spec.separate.has(letter)) {
      return { code: [], computed: false, index: start + (takesNext ? 1 : 0) };
    }

    if (spec.attached.has(letter)) {
      break;
    }
  }

  return { code: [], computed: false, index: start };
};

const scanLong = (words: readonly ShellWord[], start: number, name: string): CodeScan => {
  const word = words[start];
  const text = word?.value ?? '';
  const attached = text === name ? undefined : word && withValue(word, text.slice(name.length + 1));
  const value = attached ?? words[start + 1];

  return {
    code: isLiteral(value) ? [value] : [],
    computed: !isLiteral(value),
    index: start + (attached === undefined ? 1 : 0),
  };
};

const longName = (text: string, spec: InlineLanguage): string | undefined =>
  spec.longCode.find((name) => text === name || text.startsWith(`${name}=`));

const operandLike = (word: ShellWord | undefined): boolean =>
  word !== undefined && (word.quoted || !/^[-$`]/u.test(word.source));

// Collects every code word: `-e a -e b`, `-ne a`, `-eCODE`, `--eval=code`. A
// flag that should carry code but has no literal word counts as computed.
const scanCode = (words: readonly ShellWord[], spec: InlineLanguage): CodeScan => {
  const code: ShellWord[] = [];
  let computed = false;

  for (let index = 1; index < words.length; index += 1) {
    const word = words[index];
    const text = word?.value ?? '';

    if (!isLiteral(word)) {
      // Once code is known, a quoted word or a glob is a file operand; the interpreter stops
      // reading options at the first operand. An unquoted expansion could still be an option.
      if (code.length > 0 && operandLike(word)) {
        break;
      }

      computed = true;
    } else if (text === '--' || !text.startsWith('-')) {
      break;
    } else {
      const long = longName(text, spec);

      const found =
        long === undefined ? scanCluster(words, index, spec) : scanLong(words, index, long);

      const { index: next } = found;

      code.push(...found.code);
      computed ||= found.computed;
      index = next;
    }
  }

  return { code, computed, index: words.length };
};

const inlineVerdict = (seg: ShellInvocation, spec: InlineLanguage): OpaqueVerdict | null => {
  const { code, computed } = scanCode(seg.words, spec);

  if (computed) {
    return refuse(
      'opaque-inline-code',
      `Inline code in ${spec.name} is computed at runtime and is not inspected. ${INLINE_ADVICE}`,
    );
  }

  const risky = code.some((word) => {
    const text = spec.prepare === undefined ? word.value : spec.prepare(word.value);

    return text === null || spec.dangerous.test(text);
  });

  return risky
    ? refuse(
        'opaque-inline-code',
        `Inline code in ${spec.name} can run commands, write files or load code, and Tripwire does not inspect ${spec.name}. ${INLINE_ADVICE}`,
      )
    : null;
};

// Command strings of these shells go through the shell policy as POSIX text.
// The options below also run code before or beside that string.
const SHELL_LANGUAGES: ReadonlySet<string> = new Set([
  'fish',
  'csh',
  'tcsh',
  'elvish',
  'xonsh',
  'nu',
  'nushell',
]);

const SHELL_CODE_OPTIONS: ReadonlySet<string> = new Set([
  '-C',
  '--init-command',
  '-e',
  '--execute',
  '--config',
  '--env-config',
  '--plugin-config',
]);

const shellVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const option = seg.words
    .slice(1)
    .map((word) => word.value.split('=')[0] ?? '')
    .find((name) => SHELL_CODE_OPTIONS.has(name));

  return option === undefined
    ? null
    : refuse(
        'opaque-inline-code',
        `\`${seg.head} ${option}\` runs code before or beside the command string, in ${seg.head} syntax that Tripwire does not parse. Pass one \`-c\` string, or write a script file and review it.`,
      );
};

export { LANGUAGES, SHELL_LANGUAGES, inlineVerdict, shellVerdict };
