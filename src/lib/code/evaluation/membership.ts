import type { SyntaxNode } from '@lezer/common';

import type { ControlContext } from '../control';
import { cellName } from '../interpreter/host-store';
import { literalValue } from '../python/literals';
import { children } from '../syntax';
import type { CodeLanguage } from '../types';

interface Guard {
  readonly name: string;
  readonly positive: boolean;
  readonly values: readonly string[];
}

const soleArgument = (args: SyntaxNode | undefined): SyntaxNode | undefined => {
  if (args?.name !== 'ArgList') {
    return undefined;
  }

  const parts = children(args);

  return parts.length === 3 ? parts[1] : undefined;
};

const subject = (
  node: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): string | null => {
  if (node.name === 'VariableName') {
    return context.text(node);
  }

  if (language === 'python' || node.name !== 'CallExpression') {
    return null;
  }

  const [callee, args] = children(node);

  if (callee?.name !== 'VariableName') {
    return null;
  }

  const fn = context.bindings.get(context.text(callee));
  const key = soleArgument(args);

  if (fn?.kind !== 'symbol' || fn.name !== 'code-mode:load' || key?.name !== 'String') {
    return null;
  }

  const value = literalValue(context.text(key), language);

  return value.kind === 'string' ? cellName(value.value) : null;
};

const arrayReceiver = (
  target: SyntaxNode,
  method: string,
  context: ControlContext,
): SyntaxNode | undefined => {
  if (method === 'includes' && target.name === 'ArrayExpression') {
    return target;
  }

  if (method !== 'has' || target.name !== 'NewExpression') {
    return undefined;
  }

  const [, callee, args] = children(target);
  const set = context.bindings.get('Set');
  const values = soleArgument(args);

  return set?.kind === 'symbol' &&
    set.name === 'Set' &&
    callee?.name === 'VariableName' &&
    context.text(callee) === 'Set' &&
    values?.name === 'ArrayExpression'
    ? values
    : undefined;
};

// Only fresh literal arrays and the actual Set constructor prove membership.
// String.includes, custom methods, holes and spreads do not constrain a value.
const javascriptMembership = (
  node: SyntaxNode,
  context: ControlContext,
  language: CodeLanguage,
): Guard | null => {
  const [member, args] = children(node);
  const arg = soleArgument(args);

  if (member?.name !== 'MemberExpression' || arg === undefined) {
    return null;
  }

  const [receiver, dot, method, ...rest] = children(member);

  if (
    receiver === undefined ||
    dot?.name !== '.' ||
    method?.name !== 'PropertyName' ||
    rest.length > 0
  ) {
    return null;
  }

  const array = arrayReceiver(receiver, context.text(method), context);
  const name = subject(arg, context, language);

  if (array === undefined || name === null) {
    return null;
  }

  const entries = children(array).slice(1, -1);

  if (
    entries.length === 0 ||
    entries.length > 32 ||
    entries.some((entry, index) => entry.name !== (index % 2 === 0 ? 'String' : ','))
  ) {
    return null;
  }

  const values = entries
    .filter((entry) => entry.name === 'String')
    .map((entry) => literalValue(context.text(entry), language));

  return values.every((value) => value.kind === 'string')
    ? { name, positive: true, values: values.map((value) => value.value) }
    : null;
};

export { javascriptMembership, subject };

export type { Guard };
