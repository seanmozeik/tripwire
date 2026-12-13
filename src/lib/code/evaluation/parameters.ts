import type { SyntaxNode } from '@lezer/common';

import type { CallArguments } from '../arguments';
import { children, failInspection } from '../syntax';
import type { CodeLanguage, ClosureParameter, Value } from '../types';

interface ParameterContext {
  readonly text: (node: SyntaxNode) => string;
  readonly evaluate: (node: SyntaxNode) => Value;
  readonly annotation: (node: SyntaxNode | undefined) => void;
  readonly language: CodeLanguage;
}

// Python evaluates defaults at definition time. JavaScript evaluates them
// during the call, with prior arguments and the current captured scope.
const parseParameters = (
  params: SyntaxNode,
  context: ParameterContext,
): readonly ClosureParameter[] => {
  const fields = children(params).filter(
    (part) => !['(', ')', ',', 'TypeAnnotation', 'Optional'].includes(part.name),
  );

  const parameters: ClosureParameter[] = [];
  let keywordOnly = false;

  for (let index = 0; index < fields.length; index += 1) {
    let field = fields[index];
    let rest: ClosureParameter['rest'];

    if (field !== undefined && ['*', '**', 'Spread'].includes(field.name)) {
      rest = field.name === '**' ? 'keywords' : 'positional';
      index += 1;
      field = fields[index];
    }

    if (
      field === undefined ||
      !['VariableName', 'VariableDefinition', 'ArrayPattern', 'ObjectPattern'].includes(field.name)
    ) {
      return failInspection('Unsupported function parameter.');
    }

    const name = context.text(field);

    if (fields[index + 1]?.name === 'TypeDef') {
      context.annotation(fields[index + 1]);
      index += 1;
    }

    let fallback: Value | undefined;
    let initializer: SyntaxNode | undefined;

    if (['AssignOp', 'Equals'].includes(fields[index + 1]?.name ?? '')) {
      const expression = fields[index + 2];

      if (expression === undefined) {
        return failInspection('Missing parameter default.');
      }

      if (context.language === 'python') {
        fallback = context.evaluate(expression);
      } else {
        initializer = expression;
      }

      index += 2;
    }

    parameters.push({
      name,
      keywordOnly,
      ...(fallback !== undefined && { fallback }),
      ...(initializer !== undefined && { initializer }),
      ...(rest !== undefined && { rest }),
      ...(['ArrayPattern', 'ObjectPattern'].includes(field.name) && { pattern: field }),
    });
    keywordOnly ||= context.language === 'python' && rest !== undefined;
  }

  return parameters;
};

const effectfulDefault = (node: SyntaxNode): boolean =>
  [
    'CallExpression',
    'NewExpression',
    'DynamicImport',
    'AssignmentExpression',
    'PostfixExpression',
    'MemberExpression',
  ].includes(node.name) || children(node).some((part) => effectfulDefault(part));

interface BindingContext {
  readonly parameterValue: (parameter: ClosureParameter, given: Value | undefined) => Value;
  readonly set: (name: string, value: Value) => void;
  readonly destructure: (node: SyntaxNode, value: Value) => void;
}

const bindClosureArguments = (
  fn: Extract<Value, { kind: 'closure' }>,
  args: CallArguments,
  context: BindingContext,
): void => {
  for (const name of args.keywords.keys()) {
    if (!fn.parameters.some((param) => param.name === name || param.rest === 'keywords')) {
      return failInspection('Unknown closure keyword.');
    }
  }

  for (const [index, parameter] of fn.parameters.entries()) {
    if (
      parameter.keywordOnly !== true &&
      args.positional[index] !== undefined &&
      args.keywords.has(parameter.name)
    ) {
      return failInspection('Duplicate closure argument.');
    }

    let value: Value;

    if (parameter.rest === 'positional') {
      value = { kind: 'list', items: args.positional.slice(index) };
    } else if (parameter.rest === 'keywords') {
      value = {
        kind: 'object',
        entries: new Map(
          [...args.keywords].filter(
            ([name]) => !fn.parameters.some((param) => param.name === name),
          ),
        ),
      };
    } else {
      value = context.parameterValue(
        parameter,
        (parameter.keywordOnly === true ? undefined : args.positional[index]) ??
          args.keywords.get(parameter.name),
      );
    }

    if (parameter.pattern === undefined) {
      context.set(parameter.name, value);
    } else {
      context.destructure(parameter.pattern, value);
    }
  }
};

export { parseParameters, effectfulDefault, bindClosureArguments };
