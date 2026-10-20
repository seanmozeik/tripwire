import type { SyntaxNode } from '@lezer/common';

import { requireData, data } from './data';
import { children, failInspection } from './syntax';
import type { Value } from './types';

interface DeleteContext {
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly assign: (name: string, value: Value) => void;
}

// Deleting a name leaves it unusable, so inert data is a safe stand-in. Deleting an item must
// name a container of inert data, which the inspector then stops tracking item by item.
const deleteTargets = (parts: readonly SyntaxNode[], context: DeleteContext): void => {
  for (const target of parts.filter((part) => !['del', ','].includes(part.name))) {
    if (target.name === 'VariableName') {
      context.assign(context.text(target), data);
    } else if (target.name === 'MemberExpression' && context.text(target).endsWith(']')) {
      const [base, ...index] = children(target).filter((part) => !['[', ']'].includes(part.name));

      if (base === undefined || index.length === 0) {
        return failInspection('Unsupported delete target.');
      }

      const container = context.evaluate(base);
      requireData([container, ...index.map((part) => context.evaluate(part))]);

      if (container.kind === 'list' || container.kind === 'object') {
        container.opaque = true;
      }
    } else {
      return failInspection('Unsupported delete target.');
    }
  }
};

export { deleteTargets };
