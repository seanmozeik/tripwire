import type { SyntaxNode } from '@lezer/common';
import { parser as javascript } from '@lezer/javascript';
import { parser as python } from '@lezer/python';

import { inspectionCpuUsage } from './evaluation/cpu';
import { normalizePythonStrings } from './python/source';
import type { CodeLanguage } from './types';

const parsers = { python, javascript, typescript: javascript.configure({ dialect: 'ts' }) };
const MAX_SOURCE = 65_536;
const MAX_NODES = 12_000;
const MAX_DEPTH = 80;

class CodeInspectionError extends Error {
  override name = 'CodeInspectionError';
}

const failInspection = (message: string): never => {
  throw new CodeInspectionError(message);
};

const COMMENTS = new Set(['Comment', 'LineComment', 'BlockComment']);

// Comments carry no behavior, so no handler should see one between arguments or items.
const children = (node: SyntaxNode): SyntaxNode[] => {
  const result: SyntaxNode[] = [];

  for (let child = node.firstChild; child !== null; child = child.nextSibling) {
    if (!COMMENTS.has(child.name)) {
      result.push(child);
    }
  }

  return result;
};

const syntaxError = (language: CodeLanguage, source: string, offset: number): never => {
  const preceding = source.slice(0, offset);
  const line = preceding.split('\n').length;
  const column = offset - preceding.lastIndexOf('\n');
  const excerpt = source.slice(Math.max(0, offset - 16), offset + 32);

  const literalNewline = excerpt.includes(String.raw`\n`)
    ? String.raw` In single shell quotes, \n is two characters, not a newline; use a heredoc.`
    : '';

  return failInspection(
    `${language} syntax error at line ${line}, column ${column}: ${JSON.stringify(excerpt)}.${literalNewline}`,
  );
};

const tuplePart = (part: SyntaxNode) => part.name === ',' || part.name === 'VariableName';

// Lezer wraps a single '*' in an error node for unparenthesized
// comprehension targets. Accept only a complete, flat tuple of names with
// exactly one starred name. All other recovery nodes remain syntax errors.
const comprehensionStar = (node: SyntaxNode, source: string): boolean => {
  const { parent } = node;
  const star = node.firstChild;

  if (
    parent === null ||
    (parent.name !== 'ArgList' && !parent.name.endsWith('ComprehensionExpression')) ||
    star?.name !== '*' ||
    star.nextSibling !== null ||
    node.to !== node.from + 1 ||
    source[node.from] !== '*'
  ) {
    return false;
  }

  let left = node.prevSibling;
  let right = node.nextSibling;

  while (left !== null && tuplePart(left)) {
    left = left.prevSibling;
  }

  while (right !== null && tuplePart(right)) {
    right = right.nextSibling;
  }

  if (left?.name !== 'for' || right?.name !== 'in') {
    return false;
  }

  const target = source.slice(left.to, right.from);
  const tuple = target.split(',');

  return (
    target.indexOf('*') === target.lastIndexOf('*') &&
    tuple.length >= 2 &&
    tuple.every((part) => /^[A-Za-z_]\w*$/u.test(part.trim().replace(/^\*\s*/u, '')))
  );
};

const parseCode = (language: CodeLanguage, source: string): SyntaxNode => {
  if (source.length > MAX_SOURCE) {
    throw new CodeInspectionError('Code exceeds the source size limit.');
  }

  // Charge normalization and parser work, not time spent descheduled on a busy host.
  const started = inspectionCpuUsage();

  const overBudget = (): boolean => {
    const elapsed = inspectionCpuUsage(started);

    return elapsed.user + elapsed.system > 40_000;
  };

  const parser = parsers[language];

  const pending = parser.startParse(
    language === 'python' ? normalizePythonStrings(source, failInspection) : source,
  );

  if (overBudget()) {
    throw new CodeInspectionError('Code exceeds the parsing time budget.');
  }

  let tree = pending.advance();

  while (tree === null) {
    if (overBudget()) {
      throw new CodeInspectionError('Code exceeds the parsing time budget.');
    }

    tree = pending.advance();
  }

  let count = 0;
  let depth = 0;
  // Lezer visits nodes with one cursor. Charge CPU in bounded batches and again at the
  // end so short inputs use the same time budget as large ones.
  tree.iterate({
    enter(node) {
      count += 1;

      if (count > MAX_NODES || depth > MAX_DEPTH || (count % 32 === 0 && overBudget())) {
        throw new CodeInspectionError('Code exceeds the tree inspection budget.');
      }

      if (node.type.isError && !(language === 'python' && comprehensionStar(node.node, source))) {
        syntaxError(language, source, node.from);
      }

      depth += 1;
    },
    leave() {
      depth -= 1;
    },
  });

  if (overBudget()) {
    throw new CodeInspectionError('Code exceeds the tree inspection budget.');
  }

  return tree.topNode;
};

// Decode only unambiguous plain literals. No eval, interpreter, or dynamic imports.
const stringLiteral = (text: string, language: CodeLanguage = 'javascript'): string => {
  const raw = language === 'python' && /^[rR]["']/u.test(text);
  const literal = raw ? text.slice(1) : text;
  const [quote] = literal;

  if (quote !== '"' && quote !== "'") {
    throw new CodeInspectionError('Unsupported string literal.');
  }

  const delimiter =
    language === 'python' && literal.startsWith(quote.repeat(3)) ? quote.repeat(3) : quote;

  if (!literal.endsWith(delimiter)) {
    return failInspection('Incomplete string literal.');
  }

  const body = literal.slice(delimiter.length, -delimiter.length);

  return raw ? body : decodeEscapes(body, language);
};

const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  n: '\n',
  r: '\r',
  t: '\t',
  b: '\b',
  f: '\f',
  v: '\v',
  '\\': '\\',
  "'": "'",
  '"': '"',
};

const unicodeEscape = (
  body: string,
  index: number,
  language: CodeLanguage,
): { value: string; end: number } => {
  const prefix = body[index];
  const braced = language !== 'python' && prefix === 'u' && body[index + 1] === '{';
  const start = index + (braced ? 2 : 1);
  const count = { x: 2, u: 4, U: 8 }[prefix ?? ''] ?? 4;
  const end = braced ? body.indexOf('}', start) : start + count;
  const digits = body.slice(start, end);
  const value = Number.parseInt(digits, 16);

  if (end < start || end > body.length || !/^[0-9a-f]+$/iu.test(digits) || value > 0x10_ff_ff) {
    return failInspection('Unsupported Unicode escape.');
  }

  return { value: String.fromCodePoint(value), end: braced ? end : end - 1 };
};

const decodeEscapes = (body: string, language: CodeLanguage = 'python'): string => {
  if (!body.includes('\\')) {
    return body;
  }

  let result = '';

  for (let index = 0; index < body.length; index += 1) {
    const char = body[index];

    if (char === '\\') {
      index += 1;
      const escaped = body[index];

      if (escaped === undefined) {
        return failInspection('Incomplete escape.');
      }

      if (SIMPLE_ESCAPES[escaped] !== undefined) {
        result += SIMPLE_ESCAPES[escaped];
      } else if (escaped === 'x' || escaped === 'u' || (escaped === 'U' && language === 'python')) {
        const decoded = unicodeEscape(body, index, language);
        result += decoded.value;
        index = decoded.end;
      } else if (escaped === '\n' || escaped === '\r') {
        if (escaped === '\r' && body[index + 1] === '\n') {
          index += 1;
        }
      } else if (/\d/u.test(escaped) || (language === 'python' && escaped === 'N')) {
        return failInspection('Unsupported numeric or named character escape.');
      } else if (language === 'python') {
        result += `\\${escaped}`;
      } else if (!['\u2028', '\u2029'].includes(escaped)) {
        result += escaped;
      }
    } else {
      result += char;
    }
  }

  return result;
};

export { CodeInspectionError, children, failInspection, parseCode, stringLiteral, decodeEscapes };
