import { createHash } from 'node:crypto';

import type { WorkingDirectory } from '../working-directories';
import type { CallArguments } from './arguments';
import { data } from './data';
import type { Scope } from './scope';
import type { Value } from './types';

const identities = new WeakMap<Scope | Value, number>();
let counter = 0;

const fresh = (): number => {
  counter += 1;

  return counter;
};

const identity = (value: Scope | Value): number => {
  let id = identities.get(value);

  if (id === undefined) {
    id = fresh();
    identities.set(value, id);
  }

  return id;
};

interface Budget {
  left: number;
}

const INERT_KINDS = new Set([
  'data',
  'text',
  'unknown',
  'environment',
  'opaque-path',
  'counter',
  'hash',
]);

const scalarFingerprint = (value: Value): string | null => {
  if (value.kind === 'string') {
    return value.value.length > 256
      ? `s${value.value.length}:${createHash('sha1').update(value.value).digest('hex')}`
      : `s${JSON.stringify(value.value)}`;
  }

  if (value.kind === 'number') {
    return `n${value.value}`;
  }

  if (['path', 'file', 'archive', 'bun-file', 'image'].includes(value.kind) && 'path' in value) {
    return `${value.kind}:${JSON.stringify(value.path)}`;
  }

  if (value.kind === 'symbol' || value.kind === 'builtin') {
    return `${value.kind}:${value.name}`;
  }

  return INERT_KINDS.has(value.kind) ? value.kind : null;
};

const entriesFingerprint = (entries: ReadonlyMap<string, Value>, budget: Budget): string =>
  [...entries]
    .map(([name, item]) => `${JSON.stringify(name)}=${fingerprint(item, budget)}`)
    .join(',');

// A fingerprint is equal for two values only when they behave the same. Anything
// unusual or oversized gets a fresh token, so it never compares equal.
const fingerprint = (value: Value, budget: Budget): string => {
  budget.left -= 1;

  if (budget.left < 0) {
    return `!${fresh()}`;
  }

  const scalar = scalarFingerprint(value);

  if (scalar !== null) {
    return scalar;
  }

  if (value.kind === 'list') {
    return `l${value.opaque === true ? '!' : ''}${value.unordered === true ? '?' : ''}[${value.items
      .map((item) => fingerprint(item, budget))
      .join(',')}]`;
  }

  if (value.kind === 'sequence') {
    return `q(${fingerprint(value.item, budget)})`;
  }

  if (value.kind === 'dictionary-view') {
    return `v${value.mode}#${identity(value.receiver)}(${fingerprint(value.receiver, budget)})`;
  }

  if (value.kind === 'object') {
    return `o${value.opaque === true ? '!' : ''}{${entriesFingerprint(value.entries, budget)}}`;
  }

  if (value.kind === 'instance') {
    return `i${identity(value)}{${entriesFingerprint(value.entries, budget)}}`;
  }

  return `#${identity(value)}`;
};

const scopeFingerprint = (scope: Scope, budget: Budget): string =>
  `${identity(scope)}<${[...scope.entries()]
    .toSorted(([a], [b]) => (a < b ? -1 : 1))
    .map(([name, value]) => `${name}=${fingerprint(value, budget)}`)
    .join(';')}>`;

// A recursive call that arrives with the same arguments, the same closure scope
// chain contents, and the same working directory repeats the active call's
// behavior exactly. The active call already inspects the whole body, so the
// repeat can stop there. Any difference keeps inspecting up to the depth limit.
const recursionKey = (
  body: { readonly from: number; readonly to: number },
  scope: Scope,
  args: CallArguments,
  cwd: WorkingDirectory,
): string => {
  const budget: Budget = { left: 400 };
  const chain: string[] = [];

  for (let current: Scope | undefined = scope; current !== undefined; current = current.parent) {
    chain.push(scopeFingerprint(current, budget));
  }

  return [
    `${body.from}:${body.to}`,
    args.positional.map((value) => fingerprint(value, budget)).join(','),
    [...args.keywords].map(([name, value]) => `${name}=${fingerprint(value, budget)}`).join(','),
    JSON.stringify(cwd),
    ...chain,
  ].join('|');
};

// Exploring both sides of a base case can otherwise count forever. Widen
// only recursive numeric arguments before inspecting the body again. A
// computed path or command must still resolve under that wider input.
const recursiveArguments = (
  body: { readonly from: number; readonly to: number },
  args: CallArguments,
  active: ReadonlySet<string>,
): CallArguments => {
  if (active.size === 0) {
    return args;
  }

  const prefix = `${body.from}:${body.to}|`;

  for (const key of active) {
    if (key.startsWith(prefix)) {
      return {
        positional: args.positional.map((value) => (value.kind === 'number' ? data : value)),
        keywords: new Map(
          [...args.keywords].map(([name, value]) => [name, value.kind === 'number' ? data : value]),
        ),
      };
    }
  }

  return args;
};

export { recursionKey, recursiveArguments };
