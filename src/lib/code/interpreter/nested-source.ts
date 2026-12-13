import { Tree, type SyntaxNode } from '@lezer/common';

import type { CallArguments } from '../arguments';
import { data, requireData } from '../data';
import { deferredChanges } from '../evaluation/deferred';
import { checkResourceBounds } from '../resource-bounds';
import { children, failInspection, parseCode } from '../syntax';
import type { CodeLanguage, Value } from '../types';

interface NestedContext {
  readonly language: CodeLanguage;
  readonly topLevel: boolean;
  readonly source: string;
  readonly append: (source: string) => void;
  readonly evaluate: (expression: SyntaxNode) => Value;
  readonly statement: (statement: SyntaxNode) => void;
}

const moduleStatement = (callee: SyntaxNode): boolean => {
  const statement = callee.parent?.parent;
  const block = statement?.parent;

  return (
    statement?.name === 'ExpressionStatement' &&
    (block?.name === 'Script' ||
      (block?.name === 'StatementGroup' && block.parent?.name === 'Script'))
  );
};

const sourceOf = (
  name: string,
  callee: SyntaxNode,
  args: CallArguments,
  context: NestedContext,
): string => {
  const [input] = args.positional;

  if (
    !context.topLevel ||
    callee.name !== 'VariableName' ||
    context.source.slice(callee.from, callee.to) !== name
  ) {
    return failInspection('Indirect or locally scoped code evaluation has an unverified scope.');
  }

  if (name === 'exec' && !moduleStatement(callee)) {
    return failInspection('Python exec needs a standalone statement at module scope.');
  }

  if (input?.kind !== 'string' || args.positional.length !== 1 || args.keywords.size > 0) {
    return failInspection('Nested code needs one resolved source string with no scope overrides.');
  }

  if (context.source.length + 1 + input.value.length > 65_536) {
    return failInspection('Nested source exceeds the program size limit.');
  }

  return input.value;
};

const evaluateExpression = (node: SyntaxNode, context: NestedContext): Value => {
  const parts = children(node).filter((part) => part.name !== ';');
  const [expression] = parts;

  if (node.name !== 'ExpressionStatement' || parts.length !== 1 || expression === undefined) {
    return failInspection('Direct evaluation requires a single inspected expression.');
  }

  const result = context.evaluate(expression);
  requireData([result]);

  return result;
};

// Reparse submitted bytes only. The inner tree shares the caller's bindings,
// operation ledger, limits, and resolution policy. Offsets stay valid for
// closures that Python module-level exec may define for later calls.
const inspectNestedSource = (
  name: string,
  callee: SyntaxNode,
  args: CallArguments,
  context: NestedContext,
): Value => {
  const source = sourceOf(name, callee, args, context);
  const python = context.language === 'python';
  const root = parseCode(python ? 'python' : 'javascript', source);
  checkResourceBounds(root, source);

  if (!python) {
    const changes = deferredChanges(root, source);

    if (changes.names.size > 0 || changes.containers) {
      return failInspection('Nested JavaScript may change captured state.');
    }
  }

  const { tree } = root;
  const offset = context.source.length + 1;

  if (tree === null) {
    return failInspection('Missing nested syntax tree.');
  }

  const shifted = new Tree(tree.type, [tree], [offset], offset + source.length).topNode.firstChild;

  if (shifted === null) {
    return failInspection('Incomplete nested source.');
  }

  context.append(source);
  const statements = children(shifted);

  if (python && name === 'exec') {
    for (const statement of statements) {
      context.statement(statement);
    }

    return data;
  }

  const [only] = statements;

  if (statements.length !== 1 || only === undefined) {
    return failInspection('Direct evaluation requires a single inspected expression.');
  }

  return evaluateExpression(only, context);
};

export { inspectNestedSource };
