import type { SyntaxNode } from '@lezer/common';

import { callArguments } from './arguments';
import { requireData } from './data';
import { namedMember } from './members';
import { children, failInspection } from './syntax';
import type { CodeLanguage, Value } from './types';

interface DecoratorContext {
  readonly lookup: (name: string) => Value | undefined;
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly source: string;
  readonly language: CodeLanguage;
}

// Only the functools caches decorate a plain function, and only dataclass decorates a class.
// A cache returns the same function body, so inspecting the definition covers every call.
const inspectDecorator = (
  node: SyntaxNode,
  classDecorators: readonly string[] | undefined,
  context: DecoratorContext,
): void => {
  const parts = children(node).filter((part) => part.name !== 'At' && part.name !== ';');
  const names = parts.filter((part) => part.name === 'VariableName');
  const options = parts.find((part) => part.name === 'ArgList');
  const [first, ...rest] = names;
  let target = first === undefined ? undefined : context.lookup(context.text(first));

  for (const member of rest) {
    target =
      target === undefined
        ? undefined
        : namedMember(target, context.text(member), context.language);
  }

  const allowed =
    classDecorators ??
    (options === undefined ? ['functools.cache', 'functools.lru_cache'] : ['functools.lru_cache']);

  if (target?.kind !== 'symbol' || !allowed.includes(target.name)) {
    return failInspection(
      'Decorators other than functools caches and dataclass are not inspected.',
    );
  }

  if (options !== undefined) {
    const given = callArguments(
      children(options).filter((part) => !['(', ')', ','].includes(part.name)),
      context.evaluate,
      context.source,
      target,
    );

    requireData([...given.positional, ...given.keywords.values()]);
  }
};

export { inspectDecorator };
