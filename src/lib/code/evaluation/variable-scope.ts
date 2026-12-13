import type { SyntaxNode } from '@lezer/common';

import { data } from '../data';
import type { Scope } from '../scope';
import { children } from '../syntax';

const bindingNames = (node: SyntaxNode, scope: Scope, source: string): void => {
  if (node.name === 'VariableDefinition') {
    const name = source.slice(node.from, node.to);

    if (!scope.has(name)) {
      scope.set(name, data);
    }
  } else if (['ObjectPattern', 'ArrayPattern', 'PatternProperty'].includes(node.name)) {
    for (const part of children(node)) {
      bindingNames(part, scope, source);
    }
  }
};

// Var has function scope even when declared under if, for or a plain
// block. Before the first assignment it shadows any outer binding.
const hoistVariables = (root: SyntaxNode, scope: Scope, source: string): void => {
  if (!source.slice(root.from, root.to).includes('var')) {
    return;
  }

  const inspect = (node: SyntaxNode): void => {
    if (node.name === 'VariableDeclaration' && node.firstChild?.name === 'var') {
      for (const part of children(node)) {
        bindingNames(part, scope, source);
      }
    } else if (
      ![
        'FunctionDeclaration',
        'FunctionExpression',
        'ArrowFunction',
        'ClassDeclaration',
        'ClassExpression',
        'MethodDeclaration',
      ].includes(node.name)
    ) {
      for (let part = node.firstChild; part !== null; part = part.nextSibling) {
        inspect(part);
      }
    }
  };

  inspect(root);
};

export { hoistVariables };
