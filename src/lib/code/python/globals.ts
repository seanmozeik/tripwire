import type { SyntaxNode } from '@lezer/common';

import type { Scope } from '../scope';
import { children, failInspection } from '../syntax';

type Names = ReadonlySet<string>;

type Text = (node: SyntaxNode) => string;

const hasName = (node: SyntaxNode, names: Names, text: Text): boolean =>
  (node.name === 'VariableName' && names.has(text(node))) ||
  children(node).some((part) => hasName(part, names, text));

const bindsHere = (node: SyntaxNode, names: Names, text: Text): boolean => {
  const parts = children(node);

  const binds = (part: SyntaxNode | undefined): boolean =>
    part?.name === 'VariableName' && names.has(text(part));

  if (node.name === 'ForStatement') {
    const end = parts.findIndex((part) => part.name === 'in');

    return parts.slice(0, end).some((part) => hasName(part, names, text));
  }

  if (['WithStatement', 'TryStatement'].includes(node.name)) {
    return parts.some((part, index) => part.name === 'as' && binds(parts[index + 1]));
  }

  if (node.name === 'ImportStatement') {
    return parts.some((part) => hasName(part, names, text));
  }

  return ['FunctionDefinition', 'ClassDefinition'].includes(node.name)
    ? binds(parts.find((part) => part.name === 'VariableName'))
    : false;
};

// Nested definitions bind their own name here. Their bodies run later under
// their own global declarations and are checked at invocation.
const bindsGlobalIndirectly = (node: SyntaxNode, names: Names, text: Text): boolean => {
  if (bindsHere(node, names, text)) {
    return true;
  }

  return children(node).some((part) =>
    ['FunctionDefinition', 'ClassDefinition', 'LambdaExpression'].includes(part.name)
      ? bindsHere(part, names, text)
      : bindsGlobalIndirectly(part, names, text),
  );
};

interface DeclarationContext {
  readonly globals: Set<string>;
  readonly nonlocals: Set<string>;
  readonly text: Text;
  readonly bindings: Scope;
}

const declarePythonNames = (
  node: SyntaxNode,
  parts: readonly SyntaxNode[],
  context: DeclarationContext,
): void => {
  const names = parts.filter((candidate) => candidate.name === 'VariableName');

  if (parts[0]?.name === 'global') {
    declareGlobals(node, names, context);

    return;
  }

  if (parts[0]?.name !== 'nonlocal') {
    return failInspection('Unsupported scope declaration.');
  }

  for (const part of names) {
    const name = context.text(part);

    if (context.bindings.parent?.get(name) === undefined) {
      return failInspection('Unbound nonlocal.');
    }

    if (context.globals.has(name)) {
      return failInspection('A name cannot be both global and nonlocal.');
    }

    context.nonlocals.add(name);
  }
};

// A global declaration sends plain assignments in this function to the module
// scope, which the analyzer models like any other binding. Binding forms that
// would still create a local shadow (loop targets, "with ... as", imports,
// definitions, handlers) fail closed instead of leaving a stale module value.
const declareGlobals = (
  node: SyntaxNode,
  names: readonly SyntaxNode[],
  context: DeclarationContext,
): void => {
  const declared = new Set(names.map((part) => context.text(part)));

  if (declared.size === 0) {
    return failInspection('Empty global declaration.');
  }

  let owner = node.parent;

  while (owner !== null && owner.name !== 'FunctionDefinition') {
    owner = owner.parent;
  }

  if (owner !== null && bindsGlobalIndirectly(owner, declared, (part) => context.text(part))) {
    return failInspection('Global rebinding through this statement requires inspection.');
  }

  for (const name of declared) {
    if (context.nonlocals.has(name)) {
      return failInspection('A name cannot be both global and nonlocal.');
    }

    context.globals.add(name);
  }
};

export { declarePythonNames };
