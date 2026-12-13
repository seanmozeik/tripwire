import type { SyntaxNode } from '@lezer/common';

import { data, requireData } from '../data';
import { children, failInspection } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { checkMutation, invalidateContainer } from '../values';
import { possibleItem } from './references';

interface MutationContext {
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly language: CodeLanguage;
}

const writable = (receiver: SyntaxNode, context: MutationContext): Value => {
  const value = context.evaluate(receiver);

  if (value.kind === 'directory-entry') {
    return failInspection('A directory entry cannot be mutated after inspection.');
  }

  if (value.kind === 'environment' || (value.kind === 'symbol' && value.name === 'os.environ')) {
    return failInspection('Runtime environment mutation can change interpreter startup.');
  }

  return value;
};

const invalidateMutable = invalidateContainer;

// Python augmented assignment can mutate the selected object in place. When
// its index is unknown, aliases of any possible element lose their precision.
const invalidateItems = (value: Value): void => {
  invalidateMutable(possibleItem(value));
};

const mutationKey = (
  target: SyntaxNode,
  context: MutationContext,
): { container: Value; property: string | null } => {
  const fields = children(target);
  const [receiver, separator, key] = fields;

  if (receiver === undefined || key === undefined) {
    return failInspection('Incomplete mutation.');
  }

  const container = writable(receiver, context);

  if (separator?.name === '.' && fields.length === 3 && key.name === 'PropertyName') {
    const name = context.text(key);

    if (name.startsWith('_') || name === 'prototype' || name === 'constructor') {
      return failInspection('Instance reflection is not inspected.');
    }

    return { container, property: name };
  }

  if (separator?.name !== '[' || fields.length !== 4 || fields.at(-1)?.name !== ']') {
    return failInspection('Unsupported computed mutation target.');
  }

  const index = context.evaluate(key);
  requireData([index]);

  if (index.kind === 'string' && ['__proto__', 'prototype', 'constructor'].includes(index.value)) {
    return failInspection('Prototype mutation requires inspection.');
  }

  return { container, property: null };
};

const mutateMember = (
  target: SyntaxNode,
  expression: SyntaxNode | Value,
  context: MutationContext,
  compound = false,
): void => {
  const valueOf = () => ('kind' in expression ? expression : context.evaluate(expression));
  const first = context.language === 'python' && !compound ? valueOf() : undefined;
  const { container, property } = mutationKey(target, context);
  const value = first ?? valueOf();

  if (container.kind === 'instance' && property !== null) {
    requireData([value]);

    if (compound) {
      const prior = container.entries.get(property) ?? data;
      requireData([prior]);
      invalidateMutable(prior);
    }

    checkMutation(container);
    container.entries.set(property, compound ? data : value);

    return;
  }

  requireData([container, value]);

  if (compound && context.language === 'python') {
    invalidateItems(container);
  }

  invalidateContainer(container, [value]);
};

export { mutateMember, invalidateMutable };
