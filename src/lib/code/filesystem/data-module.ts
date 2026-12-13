import type { SyntaxNode } from '@lezer/common';

import { children, parseCode, stringLiteral } from '../syntax';

// A module can be treated as opaque data only if its entire body consists
// of literal declarations and exports. No evaluation, imports, property
// access, getters, calls, computed names or unbound references.
const SCALARS = new Set(['String', 'Number', 'BooleanLiteral', 'null']);

const isDataModule = (source: string, typescript: boolean): boolean => {
  const root = parseCode(typescript ? 'typescript' : 'javascript', source);
  const names = new Set<string>();
  const text = (node: SyntaxNode): string => source.slice(node.from, node.to);
  let exported = false;

  const property = (node: SyntaxNode): boolean => {
    const [key, colon, value, extra] = children(node);

    if (key === undefined || !['PropertyDefinition', 'String', 'Number'].includes(key.name)) {
      return false;
    }

    const name = key.name === 'String' ? stringLiteral(text(key)) : text(key);

    if (name === '__proto__' || name.includes('\\')) {
      return false;
    }

    if (colon === undefined) {
      return key.name === 'PropertyDefinition' && names.has(name);
    }

    return colon.name === ':' && value !== undefined && extra === undefined && literal(value);
  };

  const literal = (node: SyntaxNode): boolean => {
    if (SCALARS.has(node.name)) {
      return true;
    }

    if (node.name === 'VariableName') {
      return names.has(text(node));
    }

    const parts = children(node);

    switch (node.name) {
      case 'TemplateString': {
        return parts.every((part) => part.name === 'Escape');
      }

      case 'ArrayExpression': {
        return parts.every((part) => ['[', ']', ','].includes(part.name) || literal(part));
      }

      case 'ObjectExpression': {
        return parts.every(
          (part) =>
            ['{', '}', ','].includes(part.name) || (part.name === 'Property' && property(part)),
        );
      }

      case 'UnaryExpression': {
        return parts.length === 2 && parts[0]?.name === 'ArithOp' && parts[1]?.name === 'Number';
      }

      case 'BinaryExpression': {
        return (
          typescript &&
          parts.length === 3 &&
          parts[0] !== undefined &&
          parts[1]?.name === 'as' &&
          parts[2]?.name === 'const' &&
          literal(parts[0])
        );
      }

      default: {
        return false;
      }
    }
  };

  const declaration = (node: SyntaxNode): boolean => {
    const [keyword, name, equals, value, extra] = children(node).filter(
      (part) => part.name !== ';',
    );

    if (
      keyword?.name !== 'const' ||
      name?.name !== 'VariableDefinition' ||
      equals?.name !== 'Equals' ||
      value === undefined ||
      extra !== undefined ||
      names.has(text(name)) ||
      !literal(value)
    ) {
      return false;
    }

    names.add(text(name));

    return true;
  };

  const statement = (node: SyntaxNode): boolean => {
    if (node.name === 'VariableDeclaration') {
      return declaration(node);
    }

    if (node.name !== 'ExportDeclaration') {
      return false;
    }

    exported = true;
    const [, part, value, extra] = children(node).filter((item) => item.name !== ';');

    if (part?.name === 'default') {
      return value !== undefined && extra === undefined && literal(value);
    }

    if (part?.name === 'ExportGroup' && value === undefined) {
      return children(part).every(
        (item) =>
          ['{', '}', ',', 'as', 'VariableName', 'default'].includes(item.name) &&
          (item.name !== 'VariableName' ||
            item.prevSibling?.name === 'as' ||
            names.has(text(item))),
      );
    }

    return part?.name === 'VariableDeclaration' && value === undefined && declaration(part);
  };

  return children(root).every((node) => statement(node)) && exported;
};

export { isDataModule };
