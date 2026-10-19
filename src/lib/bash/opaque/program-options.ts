import type { ShellInvocation } from '../types';
import { type OpaqueVerdict, refuse } from './verdict';

// Options that make a common tool run a program named on its command line.

const optionName = (value: string): string => value.split('=')[0] ?? '';

const values = (seg: ShellInvocation): readonly string[] =>
  seg.words.slice(1).map((word) => word.value);

const option = (seg: ShellInvocation, matches: (value: string) => boolean): string | undefined =>
  values(seg).find((value) => matches(value));

const programOption = (message: string): OpaqueVerdict => refuse('opaque-program-option', message);

// ── tar ──────────────────────────────────────────────────────────────────
const TAR_HEADS: ReadonlySet<string> = new Set(['tar', 'bsdtar', 'gtar']);

const TAR_EXEC_LONG: ReadonlySet<string> = new Set([
  '--to-command',
  '--use-compress-program',
  '--info-script',
  '--new-volume-script',
  '--rmt-command',
  '--rsh-command',
]);

const TAR_EXEC_PREFIX = /^--(?:to-comm|use-compress|info-script|new-volume|rmt-comm|rsh-comm)/u;
const CHECKPOINT_EXEC = /^--checkpoint-action(?:=(?:exec|sleep|ttyout|wait|totals)|$)/u;

const tarExecOption = (seg: ShellInvocation): string | undefined => {
  const words = values(seg);
  const [first = ''] = words;
  const oldStyle = /^[a-zA-Z]+$/u.test(first) && first.includes('I');
  const dashes = words.indexOf('--');
  const options = dashes === -1 ? words : words.slice(0, dashes);

  if (oldStyle) {
    return first;
  }

  return options.find(
    (value) =>
      TAR_EXEC_LONG.has(optionName(value)) ||
      TAR_EXEC_PREFIX.test(value) ||
      CHECKPOINT_EXEC.test(value) ||
      (!value.startsWith('--') && /^-[a-zA-Z]*[IF]/u.test(value)),
  );
};

const tarVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = tarExecOption(seg);

  return found === undefined
    ? null
    : programOption(
        `\`tar ${found}\` makes tar run a program (compression helper, checkpoint action, volume or remote script). Tripwire does not inspect it. Extract or create the archive without it, and pipe through gzip or xz yourself.`,
      );
};

// ── man, less, fzf, rg ───────────────────────────────────────────────────
const MAN_OPTIONS: ReadonlySet<string> = new Set([
  '-P',
  '--pager',
  '-H',
  '--html',
  '-B',
  '--browser',
  '-M',
  '--manpath',
  '--prompt',
  '-C',
  '--config-file',
]);

const manVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = option(
    seg,
    (value) => MAN_OPTIONS.has(optionName(value)) || /^-[PHBMC]./u.test(value),
  );

  return found === undefined
    ? null
    : programOption(
        `\`man ${found}\` names a pager, browser or configuration that man runs. Remove it and read the page on standard output, for example \`man <page> | cat\`.`,
      );
};

const LESS_LONG = /^--(?:lesskey|log-file|LOG-FILE|prompt|tag-file|tags|follow-name|exit-follow)/u;

const lessVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = option(
    seg,
    (value) => value.startsWith('+') || /^-[a-zA-Z]*[koOP]/u.test(value) || LESS_LONG.test(value),
  );

  return found === undefined
    ? null
    : programOption(
        `\`less ${found}\` runs less commands (\`+!cmd\`), loads a key file or writes a log, which can run a shell command. Read the file with \`cat\` or \`head\`.`,
      );
};

const FZF_OPTIONS: ReadonlySet<string> = new Set([
  '--bind',
  '--preview',
  '--with-shell',
  '--listen',
]);

const fzfVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = option(seg, (value) => FZF_OPTIONS.has(optionName(value)));

  return found === undefined
    ? null
    : programOption(
        `\`fzf ${found}\` runs a shell command for key bindings or the preview. Remove it, or use \`fzf --filter <query>\` for non-interactive matching.`,
      );
};

const RG_OPTIONS: ReadonlySet<string> = new Set(['--pre', '--hostname-bin']);

const rgVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = option(seg, (value) => RG_OPTIONS.has(optionName(value)));

  return found === undefined
    ? null
    : programOption(
        `\`rg ${found}\` runs a program on each searched file or to find the host name. Remove it.`,
      );
};

// ── zip, expect, osascript ───────────────────────────────────────────────
const zipVerdict = (seg: ShellInvocation): OpaqueVerdict | null => {
  const found = option(seg, (value) => value.startsWith('-TT') || value === '--unzip-command');

  return found === undefined
    ? null
    : programOption(
        `\`zip ${found}\` runs a command to test the archive. Remove it; use \`unzip -t\` to test an archive.`,
      );
};

const expectVerdict = (seg: ShellInvocation): OpaqueVerdict | null =>
  option(seg, (value) => value === '-c') === undefined
    ? null
    : refuse(
        'opaque-inline-code',
        'Inline code in expect (Tcl) is not inspected: it can spawn and exec anything. Write a script file and review it, or use python3 or node.',
      );

const osascriptVerdict = (seg: ShellInvocation): OpaqueVerdict | null =>
  seg.words.some((word) => /do\s+shell\s+script/iu.test(word.value))
    ? refuse(
        'opaque-inline-code',
        'AppleScript `do shell script` runs a shell command that Tripwire does not inspect. Run the command directly in the shell so it is checked.',
      )
    : null;

const VERDICTS: ReadonlyMap<string, (seg: ShellInvocation) => OpaqueVerdict | null> = new Map([
  ...[...TAR_HEADS].map((head): [string, typeof tarVerdict] => [head, tarVerdict]),
  ['zip', zipVerdict],
  ['man', manVerdict],
  ['less', lessVerdict],
  ['fzf', fzfVerdict],
  ['rg', rgVerdict],
  ['expect', expectVerdict],
  ['osascript', osascriptVerdict],
]);

const programOptionVerdict = (seg: ShellInvocation): OpaqueVerdict | null =>
  VERDICTS.get(seg.head)?.(seg) ?? null;

export { programOptionVerdict };
