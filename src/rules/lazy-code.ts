import { type Decision, allow, warn } from '../lib/decision';
import { addedLines, readFileOrEmpty } from '../lib/diff';
import type { EditInput, WriteInput } from '../lib/event';

// Phrases that frequently signal incomplete or deferred work. Some — like
// "fallback" or "placeholder" — are also legitimate product terms (an auth
// Fallback flow, an HTML input placeholder). Rather than try to disambiguate
// Statically, we accept the false-positive rate and keep this as a non-
// Blocking warn. The advisory is written to make the intent unmistakable
// So the agent treats real-product uses as no-action and treats actual
// Stub work as a prompt to finish the job before returning to the user.
const STUB_RE: readonly RegExp[] = [
  /\bTODO\s*:/iu,
  /\bFIXME\s*:/iu,
  /\bXXX\s*:/iu,
  /\bHACK\s*:/iu,
  /\bfor now\b/iu,
  /\bnot implemented\b/iu,
  /\bNotImplementedError\b/u,
  /\btemp fix\b/iu,
  /\bplaceholder\b/iu,
  /\bbackwards?[ -]?compat(?<ibility>ibility)?\b/iu,
  /\bfor later\b/iu,
  /\blater on\b/iu,
  /\bget back to\b/iu,
  /\bI'?ll fix\b/iu,
  /\bto be implemented\b/iu,
  /\bnot yet (?<state>implemented|done)\b/iu,
  /\bstubbed\b/iu,
];

const CODE_EXT_RE =
  /\.(?<ext>ts|tsx|js|jsx|mjs|cjs|py|rs|go|rb|java|kt|swift|c|cc|cpp|h|hpp|cs|php|sh|zsh|bash|lua|ex|exs|clj|scala|dart)$/iu;

const TEST_PATH_RE =
  /(?<prefix>^|\/)(?<dir>__tests__|tests?|spec|fixtures?|mocks?|__mocks__|stories)(?<suffix>\/|$)|\.(?<ext>test|spec|fixture|mock|stories)\.[^/]+$/iu;

// Comment-syntax-agnostic. Works in `//`, `#`, `--`, `/* */`, `<!-- -->`,
// `;`, `%`, etc.
const BYPASS_RE = /tripwire-allow:[ \t]*\S/u;

// `fallback` is a normal identifier (`fallback` parameter, `x ?? fallback`).
// It signals deferred work only in prose, so it is checked in comments and
// string literals and ignored in code.
const FALLBACK_RE = /\bfallback\b/iu;

const COMMENT_START_RE = /^(?:\/\/|\/\*|\*(?!\/)|<!--|--(?=\s|$)|#(?=\s|$))/u;

const proseSegments = (line: string): string[] => {
  const trimmed = line.trimStart();

  if (COMMENT_START_RE.test(trimmed)) {
    return [trimmed];
  }

  const segments: string[] = [];
  let index = 0;

  while (index < line.length) {
    const char = line[index] ?? '';
    const rest = line.slice(index);

    if (char === '"' || char === "'" || char === '`') {
      let end = index + 1;

      while (end < line.length && line[end] !== char) {
        end += line[end] === '\\' ? 2 : 1;
      }

      segments.push(line.slice(index + 1, end));
      index = end + 1;
    } else if (
      rest.startsWith('//') ||
      rest.startsWith('/*') ||
      rest.startsWith('<!--') ||
      (/^(?:#|--)(?=\s|$)/u.test(rest) && (index === 0 || /\s/u.test(line[index - 1] ?? '')))
    ) {
      segments.push(rest);

      break;
    } else {
      index += 1;
    }
  }

  return segments;
};

const matches = (line: string): boolean => {
  if (BYPASS_RE.test(line)) {
    return false;
  }

  if (proseSegments(line).some((segment) => FALLBACK_RE.test(segment))) {
    return true;
  }

  for (const re of STUB_RE) {
    if (re.test(line)) {
      return true;
    }
  }

  return false;
};

const lazyCode = (input: EditInput | WriteInput): Decision => {
  const path = input.file_path;

  if (!CODE_EXT_RE.test(path) || TEST_PATH_RE.test(path)) {
    return allow('lazy-code');
  }

  const next = 'content' in input ? input.content : input.new_string;
  const prev = 'content' in input ? readFileOrEmpty(path) : input.old_string;

  const offenders: string[] = [];

  for (const line of addedLines(prev, next)) {
    if (matches(line)) {
      offenders.push(line.slice(0, 200));
    }
  }

  if (offenders.length === 0) {
    return allow('lazy-code');
  }

  const sample = offenders
    .slice(0, 3)
    .map((l) => `  • ${l}`)
    .join('\n');

  const more = offenders.length > 3 ? `\n  …and ${offenders.length - 3} more` : '';

  return warn(
    'lazy-code-marker',
    [
      `Heads up: line(s) you just added contain words that often signal incomplete or deferred work. The write went through — this is a flag, not a block.`,
      ``,
      `Why this exists: AI coding agents have a strong pull toward stubbing things, deferring "for now," and shipping half-built fallbacks instead of finishing the work in the same turn. The point of this warning is to push back on that pull on every iteration. If you stubbed something out for time, finish it this turn rather than leaving deferred work for later.`,
      ``,
      `If the marker is genuinely permanent — a real product term ("auth fallback flow", "retry fallback chain", an HTML input placeholder, a public API field literally named "placeholder"), a logging tag, or a comment intentionally left for a human reader — no action needed. To silence the flag on subsequent edits of that line, append \`tripwire-allow: <one-line reason>\` (any comment syntax: \`//\`, \`#\`, \`--\`, etc.).`,
      ``,
      `Flagged additions:`,
      sample + more,
    ].join('\n'),
  );
};

export { lazyCode };
