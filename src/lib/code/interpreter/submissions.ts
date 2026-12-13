import type { SyntaxNode } from '@lezer/common';

import { callArguments, type CallArguments } from '../arguments';
import { objectProperty, spreadObject } from '../containers';
import type { ControlContext } from '../control';
import { requireData } from '../data';
import { joinValues } from '../evaluation/choices';
import { conditionalValue } from '../evaluation/expressions';
import { children, failInspection } from '../syntax';
import type { CodeLanguage, CodeOperation, Value } from '../types';
import { isProcessCall } from './process';

interface SubmissionContext {
  readonly language: CodeLanguage;
  readonly source: string;
  readonly control: ControlContext;
  readonly operations: CodeOperation[];
  readonly resolve: (args: CallArguments) => Value;
}

const hasSpread = (node: SyntaxNode): boolean =>
  node.name === 'ObjectExpression' &&
  node.getChildren('Property').some((prop) => prop.getChild('Spread') !== null);

const needsSubmissionChoices = (fn: Value, parts: readonly SyntaxNode[]): boolean =>
  fn.kind === 'symbol' &&
  (fn.name === 'code-mode:tools.exec_command' || isProcessCall(fn.name)) &&
  !parts.some((part) => part.name === 'for');

const bound = (count: number): void => {
  if (count < 1 || count > 16) {
    failInspection('Too many combinations of process inputs.');
  }
};

const unwrap = (input: SyntaxNode): SyntaxNode => {
  let node = input;

  while (node.name === 'ParenthesizedExpression') {
    const parts = children(node);

    const [, child] = parts;

    if (parts.length !== 3 || child === undefined) {
      break;
    }

    node = child;
  }

  return node;
};

const propertyRows = (
  prop: SyntaxNode,
  rows: Map<string, Value>[],
  control: ControlContext,
): void => {
  const entries = new Map<string, Value>();

  if (objectProperty(prop, { text: control.text, evaluate: control.evaluate, entries })) {
    return failInspection('Unresolved key in process options.');
  }

  for (const row of rows) {
    for (const [key, value] of entries) {
      row.set(key, value);
    }

    if (row.size > 128) {
      return failInspection('Too many process options.');
    }
  }
};

// Each expression is visited once, even if an earlier spread had multiple
// shapes. Preserve key order and overwrites, including an absent property.
const optionObjects = (
  node: SyntaxNode,
  control: ControlContext,
  choices: (part: SyntaxNode) => readonly Value[],
): readonly Value[] => {
  let rows = [new Map<string, Value>()];

  for (const prop of children(node)) {
    if (!['{', '}', ','].includes(prop.name)) {
      const [head, spread] = children(prop);

      if (head?.name === 'Spread' && spread !== undefined && children(prop).length === 2) {
        const options = choices(spread);
        bound(rows.length * options.length);
        rows = rows.flatMap((row) =>
          options.map((value) => {
            const update = new Map(row);

            if (!spreadObject(update, value)) {
              return failInspection('Unresolved spread in process options.');
            }

            return update;
          }),
        );
      } else {
        propertyRows(prop, rows, control);
      }
    }
  }

  return rows.map((entries) => ({ kind: 'object', entries }));
};

const alternatives = (part: SyntaxNode, ctx: SubmissionContext): readonly Value[] => {
  const node = unwrap(part);

  if (node.name === 'ConditionalExpression') {
    let pair: readonly Value[] | undefined;

    const value = conditionalValue(node, ctx.language, ctx.control, (a, b) => {
      pair = [a, b];

      return a;
    });

    return pair ?? [value];
  }

  if (hasSpread(node)) {
    return optionObjects(node, ctx.control, (spread) => alternatives(spread, ctx));
  }

  const value = ctx.control.evaluate(part);

  if (value.kind === 'data' && value.containers !== undefined && value.incomplete !== true) {
    bound(value.containers.length);

    return value.containers;
  }

  return [value];
};

// Expand only at the call boundary. The caller keeps its original bindings.
const expandedInputs = (
  fn: Value,
  parts: readonly SyntaxNode[],
  ctx: SubmissionContext,
): readonly CallArguments[] => {
  const variants = new Map<Value, readonly Value[]>();

  const input = callArguments(
    parts,
    (part) => {
      const choices = alternatives(part, ctx);

      if (choices.length === 1 && choices[0] !== undefined) {
        return choices[0];
      }

      const marker: Value = { kind: 'unknown' };
      variants.set(marker, choices);

      return marker;
    },
    ctx.source,
    fn,
  );

  if (input.positional.length + input.keywords.size > 128) {
    return failInspection('Call exceeds the argument count limit.');
  }

  let rows = [input];

  for (const [marker, choices] of variants) {
    bound(rows.length * choices.length);
    rows = rows.flatMap((row) =>
      choices.map((choice) => {
        const replace = (v: Value): Value => (v === marker ? choice : v);

        return {
          positional: row.positional.map(replace),
          keywords: new Map([...row.keywords].map(([name, item]) => [name, replace(item)])),
        };
      }),
    );
  }

  return rows;
};

const submissionChoices = (
  fn: Value,
  parts: readonly SyntaxNode[],
  ctx: SubmissionContext,
): Value => {
  const inputs = expandedInputs(fn, parts, ctx);
  const [only] = inputs;

  if (inputs.length === 1 && only !== undefined) {
    return ctx.resolve(only);
  }

  const first = ctx.operations.length;
  const results: Value[] = [];

  for (const args of inputs) {
    // Callback bodies and effectful parameters must never be replayed
    // under an assumed alternative. Only the submission itself is repeated.
    if (ctx.language !== 'python') {
      requireData(args.positional);
    }

    const start = ctx.operations.length;
    results.push(ctx.resolve(args));

    if (ctx.operations.length - first > 32) {
      return failInspection('Too many possible child operations.');
    }

    for (let i = start; i < ctx.operations.length; i += 1) {
      const op = ctx.operations[i];

      if ((op?.kind === 'process' || op?.kind === 'shell') && op.group !== first) {
        ctx.operations[i] = { ...op, group: first };
      }
    }
  }

  return joinValues(results);
};

export { needsSubmissionChoices, submissionChoices };
