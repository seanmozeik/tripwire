import type { SyntaxNode } from '@lezer/common';

import { deferredChanges } from '../evaluation/deferred';
import { children, failInspection } from '../syntax';

// A stored helper can reassign its own accumulator or poll result. Its writes
// must not change the caller's environment or a future callback's captures.
const scopeBoundary = new Set([
  'ArrowFunction',
  'FunctionExpression',
  'FunctionDeclaration',
  'MethodDeclaration',
  'ClassExpression',
  'ClassDeclaration',
]);

const definition = (node: SyntaxNode, source: string): boolean =>
  node.name === 'VariableDefinition' &&
  /^[A-Za-z_$][\w$]*$/u.test(source.slice(node.from, node.to));

const reject = (): never => failInspection('A stored helper may change captured values.');

const checkHelperWrites = (expression: SyntaxNode, source: string): void => {
  const mutators = new Set<number>();

  const changes = deferredChanges(expression, source, (target) => {
    mutators.add(target.from);
  });

  if (changes.names.size === 0 && !changes.containers) {
    return;
  }

  const text = (node: SyntaxNode): string => source.slice(node.from, node.to);

  const inspectScope = (root: SyntaxNode, captured: ReadonlySet<string>): void => {
    const local = new Set<string>();
    const containers = new Set<string>();

    const declare = (node: SyntaxNode, added: string[]): void => {
      const parts = children(node);
      const [kind] = parts;

      for (const part of parts) {
        if (definition(part, source)) {
          const key = text(part);

          if (local.has(key)) {
            reject();
          }

          local.add(key);
          added.push(key);
        }
      }

      if (kind?.name === 'const' || kind?.name === 'let') {
        for (const [index, name] of parts.entries()) {
          const initial = parts[index + 2];

          if (
            definition(name, source) &&
            parts[index + 1]?.name === 'Equals' &&
            initial !== undefined &&
            ['ArrayExpression', 'ObjectExpression'].includes(initial.name) &&
            !changes.names.has(text(name))
          ) {
            containers.add(text(name));
          }
        }
      }
    };

    const checkWrite = (node: SyntaxNode): void => {
      if (node.name === 'MemberExpression' || node.name === 'PropertyName') {
        const receiver = node.name === 'PropertyName' ? node.parent?.firstChild : node.firstChild;

        if (receiver?.name !== 'VariableName' || !containers.has(text(receiver))) {
          reject();
        }
      }
    };

    const visit = (node: SyntaxNode, region: string[]): void => {
      const nested = scopeBoundary.has(node.name) && node !== root;

      if (nested) {
        // A callback owns its own counters, parameters and freshly created
        // arrays. It may not depend on mutable state from an outer scope.
        inspectScope(
          node,
          containers.size === 0 ? captured : new Set([...captured, ...containers]),
        );

        return;
      }

      if (node.name === 'VariableDeclaration') {
        declare(node, region);
      }

      if (
        node.name === 'VariableName' &&
        (changes.names.has(text(node)) || captured.has(text(node))) &&
        !local.has(text(node))
      ) {
        reject();
      }

      if (mutators.has(node.from)) {
        checkWrite(node);
      }

      const childRegion = ['Block', 'ForStatement'].includes(node.name) ? [] : region;

      for (const child of children(node)) {
        visit(child, childRegion);
      }

      if (childRegion !== region) {
        for (const key of childRegion) {
          local.delete(key);
          containers.delete(key);
        }
      }
    };

    for (const param of root.getChild('ParamList')?.getChildren('VariableDefinition') ??
      root.getChildren('VariableDefinition')) {
      if (definition(param, source)) {
        local.add(text(param));
      }
    }

    visit(root, []);
  };

  inspectScope(expression, new Set());
};

export { checkHelperWrites };
