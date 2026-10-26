import path from 'node:path';

import type { SyntaxNode } from '@lezer/common';

import { resolveWritePath } from '../path-resolution';
import { children, failInspection } from './syntax';

// Inline source runs in the user's own session, so a loop that never ends or an allocation that
// cannot fit in memory hangs or kills the machine rather than being denied by the file policy.
// This pass reads only literal numbers. It leaves ordinary loops and `range(1000)` alone.

const LIMIT = 10_000_000;

// Calls whose numeric arguments are sizes, counts, or lengths.
const SIZE_CALLS = new Set([
  'range',
  'bytes',
  'bytearray',
  'urandom',
  'randbytes',
  'token_bytes',
  'repeat',
  'ljust',
  'rjust',
  'center',
  'zfill',
  'read',
  'mmap',
  'Array',
  'alloc',
  'allocUnsafe',
  'allocUnsafeSlow',
  'padEnd',
  'padStart',
  'Uint8Array',
  'Uint8ClampedArray',
  'Int8Array',
  'Uint16Array',
  'Int16Array',
  'Uint32Array',
  'Int32Array',
  'Float32Array',
  'Float64Array',
  'BigInt64Array',
  'BigUint64Array',
  'ArrayBuffer',
  'SharedArrayBuffer',
  'randomBytes',
  'from',
]);

// Devices that produce data without end. Standard input and the terminal stay out: they end when
// the input does, and a script piped through them has no input left to read.
const DEVICES = /\/dev\/(?:zero|urandom|random|full)\b/u;

// Stream values preserve their source path even when a loader and open() are
// separate statements. Resolve links so an alias cannot hide an endless device.
const checkStreamRead = (submitted: string, cwd: string | null): void => {
  if (cwd === null && !path.isAbsolute(submitted)) {
    return failInspection('Stream reads need a known working directory.');
  }

  const target = cwd === null ? path.resolve(submitted) : path.resolve(cwd, submitted);

  if (DEVICES.test(resolveWritePath(target))) {
    failInspection(
      'A structured-data loader cannot read an endless device stream. Use a finite file or standard input.',
    );
  }
};

// File readers that take the whole file, however large.
const WHOLE_READS = new Set([
  'readFileSync',
  'readFile',
  'createReadStream',
  'file',
  'read_bytes',
  'read_text',
  'readlines',
  'readline',
  'readall',
  'copyfileobj',
  // The supported structured-data loaders consume their checked stream to EOF.
  'load',
]);

const FUNCTIONS = new Set([
  'FunctionDefinition',
  'LambdaExpression',
  'ClassDefinition',
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunction',
  'ClassDeclaration',
  'MethodDeclaration',
]);

const LOOPS = new Set(['ForStatement', 'WhileStatement', 'DoStatement']);
const THROWS = new Set(['ReturnStatement', 'RaiseStatement', 'ThrowStatement']);
const EXITS = new Set(['exit', 'quit', '_exit', 'abort']);
const NUMBER_OPERATORS = new Set(['*', '**', '+', '-', '<<']);

const numberOf = (text: string): number | null => {
  const cleaned = text.replaceAll('_', '').replace(/n$/u, '');
  const value = /^0[0-7]+$/u.test(cleaned) ? Number.parseInt(cleaned, 8) : Number(cleaned);

  return Number.isNaN(value) ? null : value;
};

const operandNodes = (node: SyntaxNode): SyntaxNode[] =>
  children(node).filter((child) => !['(', ')'].includes(child.name));

// Fold a literal integer expression. Anything with a name or a call in it is unknown.
const constant = (node: SyntaxNode, source: string, depth = 0): number | null => {
  if (depth > 16) {
    return null;
  }

  if (node.name === 'Number') {
    return numberOf(source.slice(node.from, node.to));
  }

  if (node.name === 'ParenthesizedExpression') {
    const [inner] = operandNodes(node);

    return inner === undefined ? null : constant(inner, source, depth + 1);
  }

  if (node.name !== 'BinaryExpression') {
    return null;
  }

  const [left, operator, right] = children(node);

  if (left === undefined || operator === undefined || right === undefined) {
    return null;
  }

  const op = source.slice(operator.from, operator.to);
  const a = constant(left, source, depth + 1);
  const b = constant(right, source, depth + 1);

  if (a === null || b === null || !NUMBER_OPERATORS.has(op)) {
    return null;
  }

  switch (op) {
    case '*': {
      return a * b;
    }

    case '**': {
      return a ** b;
    }

    case '+': {
      return a + b;
    }

    case '-': {
      return a - b;
    }

    default: {
      return b > 64 ? Number.POSITIVE_INFINITY : a * 2 ** b;
    }
  }
};

const calleeName = (call: SyntaxNode, source: string): string => {
  const [callee] = children(call);

  if (callee?.name === 'MemberExpression') {
    const property = children(callee).findLast((child) => child.name === 'PropertyName');

    return property === undefined ? '' : source.slice(property.from, property.to);
  }

  return callee === undefined ? '' : source.slice(callee.from, callee.to);
};

const argumentNodes = (call: SyntaxNode): SyntaxNode[] => {
  const list = children(call).find((child) => child.name === 'ArgList');

  return list === undefined ? [] : operandNodes(list);
};

const tooBig = (value: number | null): boolean => value !== null && value > LIMIT;

// `Array.from({ length: 1e10 })` and `new Array(1e10)` allocate by a literal size.
const oversizedArgument = (node: SyntaxNode, source: string): boolean => {
  if (tooBig(constant(node, source))) {
    return true;
  }

  return (
    node.name === 'ObjectExpression' &&
    children(node).some((property) => {
      const value = children(property).findLast((child) => child.name !== '}');

      return (
        property.name === 'Property' &&
        source.slice(property.from, property.to).startsWith('length') &&
        value !== undefined &&
        tooBig(constant(value, source))
      );
    })
  );
};

const NON_NUMBER_OPERANDS = new Set([
  'String',
  'FormatString',
  'ArrayExpression',
  'TupleExpression',
  'TemplateString',
]);

const operatorOf = (node: SyntaxNode, source: string): string => {
  const [, operator] = children(node);

  return operator === undefined ? '' : source.slice(operator.from, operator.to);
};

// Repeating a literal string, list, or tuple by a huge literal count, or raising to a huge power.
const oversizedOperation = (node: SyntaxNode, source: string): string | null => {
  const [left, , right] = children(node);

  if (left === undefined || right === undefined) {
    return null;
  }

  const op = operatorOf(node, source);

  if (op === '*') {
    const repeated =
      (NON_NUMBER_OPERANDS.has(left.name) && tooBig(constant(right, source))) ||
      (NON_NUMBER_OPERANDS.has(right.name) && tooBig(constant(left, source)));

    return repeated ? 'repeats a literal by more than ten million' : null;
  }

  const exponent = constant(right, source);
  const base = constant(left, source);

  return op === '**' && exponent !== null && exponent > 100_000 && base !== null && base > 1
    ? 'raises a number to a huge literal power'
    : null;
};

// Whether the loop body can leave the loop: a break that belongs to it, a labeled break, a
// return, a raise or throw, or a call that exits the process. Nested functions do not count.
const canLeave = (node: SyntaxNode, source: string, nested: boolean): boolean =>
  children(node).some((child) => {
    if (FUNCTIONS.has(child.name)) {
      return false;
    }

    if (THROWS.has(child.name)) {
      return true;
    }

    if (child.name === 'BreakStatement') {
      return !nested || /^break\s+\w/u.test(source.slice(child.from, child.to));
    }

    if (child.name === 'CallExpression' && EXITS.has(calleeName(child, source))) {
      return true;
    }

    return canLeave(child, source, nested || LOOPS.has(child.name));
  });

const alwaysTrue = (node: SyntaxNode | undefined, source: string): boolean => {
  if (node === undefined) {
    return false;
  }

  if (node.name === 'ParenthesizedExpression') {
    return alwaysTrue(operandNodes(node)[0], source);
  }

  if (node.name === 'Boolean' || node.name === 'BooleanLiteral') {
    return /^(?:True|true)$/u.test(source.slice(node.from, node.to));
  }

  const value = node.name === 'Number' ? constant(node, source) : null;

  return value !== null && value !== 0;
};

// The loop condition node and the body that follows it.
const loopParts = (loop: SyntaxNode): { condition?: SyntaxNode; infiniteFor: boolean } => {
  const parts = children(loop);

  if (loop.name === 'ForStatement') {
    const spec = parts.find((child) => child.name === 'ForSpec');
    const semicolons = spec === undefined ? [] : children(spec).filter((c) => c.name === ';');
    const [first, second] = semicolons;

    // `for (;;)` and `for (init;;update)` have no test between the semicolons.
    return { infiniteFor: first !== undefined && second !== undefined && second.from === first.to };
  }

  const condition =
    loop.name === 'DoStatement'
      ? parts.findLast((child) => child.name === 'ParenthesizedExpression')
      : parts.find((child) => child.name !== 'while');

  return condition === undefined ? { infiniteFor: false } : { condition, infiniteFor: false };
};

const unboundedLoop = (loop: SyntaxNode, source: string): boolean => {
  if (
    loop.name !== 'WhileStatement' &&
    loop.name !== 'DoStatement' &&
    loop.name !== 'ForStatement'
  ) {
    return false;
  }

  const { condition, infiniteFor } = loopParts(loop);

  return (
    (infiniteFor || (loop.name !== 'ForStatement' && alwaysTrue(condition, source))) &&
    !canLeave(loop, source, false)
  );
};

const checkCall = (call: SyntaxNode, source: string): string | null => {
  const name = calleeName(call, source);

  if (name === 'setInterval' && !/\b(?:clearInterval|exit|unref|SIGINT|SIGTERM)\b/u.test(source)) {
    return 'starts a timer that never ends';
  }

  if (!SIZE_CALLS.has(name)) {
    return null;
  }

  return argumentNodes(call).some((argument) => oversizedArgument(argument, source))
    ? `passes a literal size above ${LIMIT} to ${name}`
    : null;
};

const allNodes = (root: SyntaxNode): SyntaxNode[] => {
  const result: SyntaxNode[] = [];
  const stack = [root];

  for (let node = stack.pop(); node !== undefined; node = stack.pop()) {
    result.push(node);
    stack.push(...children(node));
  }

  return result;
};

const constantWithin = (node: SyntaxNode, source: string): boolean => {
  const value = constant(node, source);

  return value !== null && value <= LIMIT;
};

const isCall = (node: SyntaxNode): boolean =>
  node.name === 'CallExpression' || node.name === 'NewExpression';

// A read that takes the whole file, or has no literal size cap below the limit.
const uncappedRead = (node: SyntaxNode, source: string): boolean => {
  const name = calleeName(node, source);
  const [argument] = argumentNodes(node);

  return (
    WHOLE_READS.has(name) ||
    (name === 'read' && (argument === undefined || !constantWithin(argument, source)))
  );
};

// The statement that holds a call. A device named in the same statement as an uncapped read is
// the read's source.
const enclosingStatement = (node: SyntaxNode): SyntaxNode => {
  let current = node;

  while (current.parent !== null && !/(?:Statement|Declaration|Script)$/u.test(current.name)) {
    current = current.parent;
  }

  return current;
};

// Reading a device never ends unless the read has a literal size cap below the limit.
const unboundedDeviceRead = (nodes: readonly SyntaxNode[], source: string): boolean =>
  nodes.some((node) => {
    if (!isCall(node) || !uncappedRead(node, source)) {
      return false;
    }

    const statement = enclosingStatement(node);
    const text = source.slice(statement.from, statement.to);

    return DEVICES.test(text);
  });

const nodeFinding = (node: SyntaxNode, source: string): string | null => {
  if (isCall(node)) {
    return checkCall(node, source);
  }

  return node.name === 'BinaryExpression' ? oversizedOperation(node, source) : null;
};

const checkResourceBounds = (root: SyntaxNode, source: string): void => {
  const nodes = allNodes(root);

  for (const node of nodes) {
    if (unboundedLoop(node, source)) {
      failInspection(
        'A loop with no break, return, or exit never ends, so inline source could hang the session. Add a bound or an exit condition.',
      );
    }

    const found = nodeFinding(node, source);

    if (found !== null) {
      failInspection(
        `Inline source ${found}. The inspector refuses allocations above ten million elements or bytes.`,
      );
    }
  }

  if (unboundedDeviceRead(nodes, source)) {
    failInspection(
      'Inline source reads /dev/zero, /dev/urandom, /dev/random, or /dev/full without a literal size cap below ten million, so the read never ends.',
    );
  }
};

export { checkResourceBounds, checkStreamRead };
