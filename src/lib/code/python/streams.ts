import type { SyntaxNode } from '@lezer/common';

import type { CallArguments } from '../arguments';
import { TEMP_DIRECTORY } from '../builtins';
import { data, requireData, text } from '../data';
import type { OperationContext } from '../operations';
import { checkStreamRead } from '../resource-bounds';
import { failInspection } from '../syntax';
import type { Value } from '../types';

const streamValue = (value: Value): Value => {
  if (value.kind === 'builtin' && value.name === 'temp-directory') {
    return { kind: 'string', value: TEMP_DIRECTORY };
  }

  if (
    (value.kind === 'list' && value.directoryStream === true) ||
    (value.kind === 'sequence' && value.item.kind === 'directory-entry') ||
    value.kind === 'file' ||
    value.kind === 'file-set' ||
    value.kind === 'archive' ||
    (value.kind === 'builtin' && value.name === 'io-buffer')
  ) {
    return value;
  }

  return failInspection('Context manager callbacks require review.');
};

interface WithContext {
  readonly suppress: (body: SyntaxNode) => void;
  readonly evaluate: (part: SyntaxNode) => Value;
  readonly bind: (target: SyntaxNode, value: Value) => void;
  readonly statement: (node: SyntaxNode) => void;
}

// Each manager can depend on a binding created by an earlier one. An unknown
// manager can execute arbitrary enter and exit handlers, even without an alias.
const withStreams = (parts: readonly SyntaxNode[], context: WithContext): void => {
  const body = parts.at(-1);

  if (body?.name !== 'Body' || parts[0]?.name !== 'with' || parts.length < 3) {
    return failInspection('Unsupported context manager syntax.');
  }

  let index = 1;

  while (index < parts.length - 1) {
    const expression = parts[index];

    if (expression === undefined) {
      return failInspection('Missing context manager.');
    }

    const manager = context.evaluate(expression);

    if (manager.kind === 'builtin' && manager.name === 'suppress') {
      if (parts.length !== 3) {
        return failInspection('Exception suppression needs one context manager.');
      }

      context.suppress(body);

      return;
    }

    const value = streamValue(manager);
    index += 1;

    if (parts[index]?.name === 'as') {
      const target = parts[index + 1];

      if (target?.name !== 'VariableName') {
        return failInspection('Unsupported context binding.');
      }

      context.bind(target, value);
      index += 2;
    }

    if (index < parts.length - 1 && parts[index]?.name !== ',') {
      return failInspection('Unsupported context manager sequence.');
    }

    index += 1;
  }

  context.statement(body);
};

const consumers = new Set([
  'list',
  'tuple',
  'set',
  'sorted',
  'min',
  'max',
  'sum',
  'any',
  'all',
  'enumerate',
  'iter',
  'next',
  'map',
  'filter',
  'zip',
  'reversed',
  'collections.Counter',
]);

const checkInput = (target: string, context: OperationContext): void => {
  for (const cwd of context.cwdChoices ?? [context.cwd]) {
    checkStreamRead(target, cwd);
  }
};

const streamInput = (value: Value, context: OperationContext): Value => {
  if (value.kind === 'file-set') {
    for (const file of value.files) {
      checkInput(file.path, context);
    }

    return data;
  }

  if (value.kind === 'file') {
    checkInput(value.path, context);

    return value.binary === true ? { kind: 'bytes' } : text;
  }

  return value.kind === 'symbol' && value.name === 'sys.stdin' ? text : value;
};

// Only replace a stream in a position that consumes lines. A handle in a
// callback, path, output or keyword slot must retain its original identity.
const streamArguments = (
  fn: Value,
  input: CallArguments,
  context: OperationContext,
): CallArguments => {
  if (fn.kind !== 'symbol' || !consumers.has(fn.name)) {
    return input;
  }

  const index = fn.name === 'map' || fn.name === 'filter' ? 1 : 0;

  if (
    !input.positional.some(
      (v) =>
        v.kind === 'file' ||
        v.kind === 'file-set' ||
        (v.kind === 'symbol' && v.name === 'sys.stdin'),
    )
  ) {
    return input;
  }

  return {
    ...input,
    positional: input.positional.map((value, i) =>
      i === index || fn.name === 'zip' ? streamInput(value, context) : value,
    ),
  };
};

const stdinCall = (name: string, args: readonly Value[]): Value | null => {
  if (name === 'input' && args.length <= 1) {
    requireData(args);

    return text;
  }

  if (
    ['sys.stdin.isatty', 'sys.stdout.isatty', 'sys.stderr.isatty'].includes(name) &&
    args.length === 0
  ) {
    return data;
  }

  if (name !== 'sys.stdin.readline' && name !== 'sys.stdin.readlines') {
    return null;
  }

  requireData(args);

  if (args.length > 1) {
    return failInspection('Expected a single optional input size.');
  }

  return name === 'sys.stdin.readline' ? text : data;
};

export { withStreams, streamArguments, stdinCall };
