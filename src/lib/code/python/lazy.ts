import type { SyntaxNode } from '@lezer/common';

import { containersOf } from '../evaluation/references';
import type { Scope, Scopes, ScopeSnapshot } from '../scope';
import { failInspection } from '../syntax';
import type { CodeOperation, Value } from '../types';
import { guardIteration } from '../values';

const isGenerator = (node: SyntaxNode): boolean => {
  if (node.name === 'YieldStatement' || node.name === 'YieldExpression') {
    return true;
  }

  if (
    node.name === 'FunctionDefinition' ||
    node.name === 'LambdaExpression' ||
    node.name === 'ClassDefinition'
  ) {
    return false;
  }

  for (let part = node.firstChild; part !== null; part = part.nextSibling) {
    if (isGenerator(part)) {
      return true;
    }
  }

  return false;
};

class LazyReads {
  readonly #names = new Map<Scope, Set<string>>();
  readonly #inputs = new Set<Value>();
  readonly #before: ScopeSnapshot;

  constructor(scopes: Scopes) {
    this.#before = scopes.snapshot();
  }

  read(scope: Scope, name: string, value: Value): void {
    let owner = scope;

    while (!owner.has(name) && owner.parent !== undefined) {
      owner = owner.parent;
    }

    const initial = this.#before.get(owner);

    if (initial === undefined || initial.get(name) !== owner.own(name)) {
      return;
    }

    const names = this.#names.get(owner) ?? new Set<string>();
    names.add(name);
    this.#names.set(owner, names);
    this.observe(value);
  }

  observe(value: Value): void {
    if (this.#inputs.has(value)) {
      return;
    }

    if (value.kind === 'data' && value.containers !== undefined) {
      this.#inputs.add(value);

      for (const item of value.containers) {
        this.observe(item);
      }
    } else if (value.kind === 'list' || value.kind === 'object') {
      this.#inputs.add(value);

      for (const item of value.kind === 'list' ? value.items : value.entries.values()) {
        this.observe(item);
      }
    } else if (value.kind === 'instance') {
      this.#inputs.add(value);

      for (const item of value.entries.values()) {
        this.observe(item);
      }
    } else if (
      value.kind === 'dictionary-view' ||
      value.kind === 'bound-method' ||
      value.kind === 'method'
    ) {
      this.observe(value.receiver);
    }
  }

  finish(effects: boolean): void {
    // A generator may never run. Its assignments cannot establish a new fact
    // about the enclosing scope at the point where it was constructed.
    for (const [scope, bindings] of this.#before) {
      if (
        scope.size !== bindings.size ||
        [...bindings].some(([name, prior]) => scope.own(name) !== prior)
      ) {
        failInspection('A deferred callable can change an outer binding.');
      }
    }

    for (const [scope, names] of this.#names) {
      for (const name of names) {
        scope.protect(name, effects);
      }
    }

    for (const input of this.#inputs) {
      guardIteration(input);
    }
  }
}

// Inspect a lazy body once, retaining just the dependencies that must stay
// stable for its recorded effects. Nested generators share a read set.
class LazyPython {
  active: LazyReads | undefined;
  #pending = false;
  readonly #destinations = new Set<Value>();

  // Update() and extend() may insert each yielded item before asking for
  // the next. An alias of the destination can now reach values that were
  // absent at call entry, so its original snapshot cannot be used here.
  consume(target: Value, visit: () => Value): Value {
    const outputs = containersOf(target);

    for (const output of outputs) {
      if (this.#destinations.has(output)) {
        return failInspection('A generator reuses a collection while updating it.');
      }

      this.#destinations.add(output);
    }

    try {
      return visit();
    } finally {
      for (const output of outputs) {
        this.#destinations.delete(output);
      }
    }
  }

  observe(value: Value): void {
    this.active?.observe(value);

    if (this.#destinations.size > 0) {
      const source =
        value.kind === 'method' || value.kind === 'bound-method' ? value.receiver : value;

      if (containersOf(source).some((item) => this.#destinations.has(item))) {
        failInspection('A generator reads a collection while updating it.');
      }
    }
  }

  get unstableCwd(): boolean {
    return this.active !== undefined || this.#pending;
  }

  run(
    scopes: Scopes,
    operations: readonly CodeOperation[],
    inspect: () => Value,
    inputs: readonly Value[] = [],
  ): Value {
    const prior = this.active;
    const reads = prior ?? new LazyReads(scopes);
    this.active = reads;

    for (const value of inputs) {
      reads.observe(value);
    }

    const start = operations.length;
    const result = inspect();
    this.active = prior;

    if (prior === undefined) {
      const effects = operations.length !== start;
      reads.finish(effects || containersOf(result).length > 0);
      this.#pending ||= effects;
    }

    return result;
  }
}

export { isGenerator, LazyPython };
