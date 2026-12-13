import { Tree, type SyntaxNode } from '@lezer/common';

import { data, requireData } from '../data';
import { joinValues } from '../evaluation/choices';
import { checkResourceBounds } from '../resource-bounds';
import type { Scope } from '../scope';
import { children, failInspection, parseCode } from '../syntax';
import type { Value } from '../types';
import { textValue, guardIteration } from '../values';
import { checkHelperWrites } from './helper-scope';
import { cellName, HostValues, type InspectionContext } from './host-store';

const singleExpression = (root: SyntaxNode): SyntaxNode => {
  const [statement, ...other] = children(root);

  if (statement?.name !== 'ExpressionStatement' || other.length > 0) {
    return failInspection('Expected one Code Mode helper expression.');
  }

  const parts = children(statement).filter((part) => part.name !== ';');
  let [expression] = parts;

  if (expression === undefined || parts.length !== 1) {
    return failInspection('Unexpected Code Mode helper syntax.');
  }

  while (expression.name === 'ParenthesizedExpression') {
    const [, inner] = children(expression);

    if (inner === undefined || children(expression).length !== 3) {
      return failInspection('Incomplete helper expression.');
    }

    expression = inner;
  }

  if (!['ArrowFunction', 'FunctionExpression'].includes(expression.name)) {
    return failInspection('Code Mode only accepts a statically parsed function helper here.');
  }

  return expression;
};

// Preserve source offsets for a returned closure without running it or reparsing
// the enclosing program. The helper shares its caller's CPU and operation budgets.
const parseHelper = (source: string, offset: number): SyntaxNode => {
  const root = parseCode('javascript', source);
  checkResourceBounds(root, source);
  checkHelperWrites(singleExpression(root), source);

  const { tree } = root;

  if (tree === null) {
    return failInspection('Missing Code Mode helper syntax tree.');
  }

  const shifted = new Tree(tree.type, [tree], [offset], offset + source.length).topNode.firstChild;

  if (shifted === null) {
    return failInspection('Incomplete helper source.');
  }

  return singleExpression(shifted);
};

// Only JSON-shaped, ordered values can be recovered exactly. Recheck on
// load in case an alias changed between the store and the first read.
const cellValue = (root: Value, protect = false): boolean => {
  const pending = [root];
  const seen = new Set<Value>();

  while (pending.length > 0) {
    const value = pending.pop();

    if (value !== undefined && !seen.has(value)) {
      seen.add(value);

      if (seen.size > 2048) {
        return false;
      }

      if (value.kind === 'object' || value.kind === 'list') {
        if (value.opaque === true || (value.kind === 'list' && value.unordered === true)) {
          return false;
        }

        if (protect) {
          guardIteration(value);
        }

        const items = value.kind === 'list' ? value.items : value.entries.values();

        if (
          pending.length + (value.kind === 'list' ? value.items.length : value.entries.size) >
          2048
        ) {
          return false;
        }

        for (const child of items) {
          pending.push(child);
        }
      } else if (!['string', 'number', 'boolean'].includes(value.kind)) {
        return false;
      }
    }
  }

  return true;
};

// A straight-line edit can consume its own old string once. No callbacks,
// computed receivers, deferred writes or other reads may see that value.
const stringEdits = new Set(['replace', 'replaceAll', 'trim', 'trimStart', 'trimEnd']);

const editReceiver = (node: SyntaxNode, source: string): number | null => {
  const [callee, args] = children(node);
  const text = (part: SyntaxNode): string => source.slice(part.from, part.to);

  if (
    node.parent?.name !== 'ExpressionStatement' ||
    node.parent.parent?.name !== 'Script' ||
    callee?.name !== 'VariableName' ||
    text(callee) !== 'store' ||
    args?.name !== 'ArgList'
  ) {
    return null;
  }

  const [, key, , initial] = children(args);

  if (key?.name !== 'String') {
    return null;
  }

  return editedString(initial, text);
};

const editedString = (
  initial: SyntaxNode | undefined,
  text: (part: SyntaxNode) => string,
): number | null => {
  let receiver = initial;

  while (receiver?.name === 'CallExpression') {
    const [member, edits] = children(receiver);

    if (member?.name === 'VariableName' && text(member) === 'load') {
      return receiver.from;
    }

    if (
      member?.name !== 'MemberExpression' ||
      edits?.name !== 'ArgList' ||
      !children(edits).every((item) => ['(', ')', ',', 'String'].includes(item.name))
    ) {
      return null;
    }

    const [value, dot, method] = children(member);

    if (dot?.name !== '.' || method?.name !== 'PropertyName' || !stringEdits.has(text(method))) {
      return null;
    }

    receiver = value;
  }

  return null;
};

interface CellContext {
  readonly source: () => string;
  readonly evaluate: (expression: SyntaxNode, source: string) => Value;
}

class CellBindings {
  readonly #entries = new Map<string, Value>();
  readonly #consumed = new Map<string, number | null>();
  readonly #helpers = new Map<string, SyntaxNode>();
  #dynamicKey = false;

  readonly #storeSnapshot: HostValues;

  readonly #scope: Scope;

  constructor(scope: Scope, store?: InspectionContext['codeModeStore']) {
    this.#scope = scope;
    this.#storeSnapshot = new HostValues(store);
  }

  // A straight-line overwrite before the first read supersedes a known
  // value. A conditional or deferred store permanently invalidates that key.
  #store(node: SyntaxNode, args: readonly Value[], source: string): Value {
    const [key, value] = args;

    if (args.length !== 2 || value === undefined) {
      return failInspection('Invalid Code Mode store input.');
    }

    if (key?.kind !== 'string') {
      if (this.#consumed.size > 0) {
        return failInspection('A dynamic store key may replace an inspected value.');
      }

      this.#dynamicKey = true;

      return data;
    }

    const read = this.#consumed.get(key.value);

    if (read !== undefined) {
      if (read === null || value.kind !== 'string' || editReceiver(node, source) !== read) {
        return failInspection('A stored value was replaced after inspection.');
      }

      this.#consumed.delete(key.value);
    }

    const simple =
      node.parent?.name === 'ExpressionStatement' &&
      node.parent.parent?.name === 'Script' &&
      this.#entries.get(key.value)?.kind !== 'data' &&
      cellValue(value);

    this.#entries.set(key.value, simple ? value : data);

    return data;
  }

  #prior(key: string): Value {
    const saved = this.#storeSnapshot.get(key);
    const name = cellName(key);

    if (saved.kind !== 'data' || name === null) {
      return saved;
    }

    if (!this.#scope.has(name)) {
      this.#scope.set(name, data);
    }

    const fact = this.#scope.get(name);

    return fact?.kind === 'string' || fact?.kind === 'string-set' ? fact : data;
  }

  #load(key: Value | undefined, offset: number): Value {
    if (this.#dynamicKey || key?.kind !== 'string') {
      return data;
    }

    const result = this.#entries.get(key.value) ?? this.#prior(key.value);

    if (result.kind !== 'data') {
      if (result.kind !== 'string-set' && !cellValue(result, true)) {
        return data;
      }

      this.#consumed.set(
        key.value,
        result.kind === 'string' && !this.#consumed.has(key.value) ? offset : null,
      );
    }

    return result;
  }

  #helper(value: Value | undefined, context: CellContext): Value {
    if (value?.kind === 'string-set') {
      return joinValues(value.values.map((item) => this.#helper(textValue(item), context)));
    }

    if (value?.kind !== 'string') {
      return failInspection('Code Mode helper source is unavailable in this cell.');
    }

    const cached = this.#helpers.get(value.value);

    if (cached !== undefined) {
      return context.evaluate(cached, context.source());
    }

    const offset = context.source().length + 1;

    if (this.#helpers.size >= 8 || offset + value.value.length > 65_536) {
      return failInspection('Code Mode exceeds the nested source budget.');
    }

    const expression = parseHelper(value.value, offset);
    this.#helpers.set(value.value, expression);

    return context.evaluate(expression, `${context.source()}\n${value.value}`);
  }

  call(node: SyntaxNode, name: string, args: readonly Value[], context: CellContext): Value {
    requireData(args);

    if (name === 'code-mode:store') {
      return this.#store(node, args, context.source());
    }

    if (args.length !== 1) {
      return failInspection('Expected a single Code Mode argument.');
    }

    if (name === 'code-mode:load') {
      return this.#load(args[0], node.from);
    }

    const [callee] = children(node);

    if (
      callee?.name !== 'VariableName' ||
      context.source().slice(callee.from, callee.to) !== 'eval'
    ) {
      return failInspection('Indirect evaluation has an unverified scope.');
    }

    return this.#helper(args[0], context);
  }
}

export { CellBindings };
