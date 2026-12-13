import { joinValues } from './evaluation/choices';
import { failInspection } from './syntax';
import type { Value } from './types';
import { unknown } from './values';

class Scope extends Map<string, Value> {
  readonly parent: Scope | undefined;
  #observed: Set<string> | undefined;
  #deferredData: Set<string> | undefined;
  #prefixes?: Set<Map<string, Value>>;

  observeWrites(prefix: Map<string, Value>): void {
    (this.#prefixes ??= new Set()).add(prefix);
  }

  stopObservingWrites(prefix: Map<string, Value>): void {
    this.#prefixes?.delete(prefix);
  }

  protect(name: string, exact: boolean): void {
    if (exact) {
      (this.#observed ??= new Set()).add(name);
    } else {
      (this.#deferredData ??= new Set()).add(name);
    }
  }

  override set(name: string, value: Value): this {
    // If the result carried no known values, scalar changes are harmless.
    // A new callable or mutable reference still needs fresh inspection.
    if (
      this.#deferredData?.has(name) === true &&
      this.get(name) !== value &&
      !['string', 'number', 'boolean', 'text', 'bytes', 'string-set'].includes(value.kind)
    ) {
      failInspection('A deferred operation observes a new capability or reference.');
    }

    if (this.#observed?.has(name) === true && this.get(name) !== value) {
      failInspection('A deferred operation observes a reassigned variable.');
    }

    if (this.#prefixes !== undefined) {
      for (const prefix of this.#prefixes) {
        const prior = prefix.get(name) ?? this.get(name) ?? unknown;
        prefix.set(name, joinValues([prior, value]));
      }
    }

    return super.set(name, value);
  }

  // Restoring the analysis cursor is not an assignment by the program.
  restoreBinding(name: string, value: Value): void {
    super.set(name, value);
  }

  // Builtins are immutable fallback bindings. Only user overrides belong in branch snapshots.
  readonly #defaults: ReadonlyMap<string, Value> | undefined;

  constructor(parent?: Scope, defaults?: ReadonlyMap<string, Value>) {
    super();
    this.parent = parent;
    this.#defaults = defaults;
  }

  override get(name: string): Value | undefined {
    return super.get(name) ?? this.parent?.get(name) ?? this.#defaults?.get(name);
  }

  /** The binding held by this scope itself, ignoring parents. */
  own(name: string): Value | undefined {
    return super.get(name);
  }

  assign(name: string, value: Value): void {
    if (super.has(name) || this.parent?.get(name) === undefined) {
      this.set(name, value);
    } else {
      this.parent.assign(name, value);
    }
  }
}

type ScopeSnapshot = ReadonlyMap<Scope, ReadonlyMap<string, Value>>;

class Scopes {
  readonly #scopes = new Set<Scope>();

  create(parent?: Scope, defaults?: ReadonlyMap<string, Value>): Scope {
    const scope = new Scope(parent, defaults);
    this.#scopes.add(scope);

    return scope;
  }

  release(scope: Scope): void {
    this.#scopes.delete(scope);
  }

  snapshot(): ScopeSnapshot {
    const scopes = new Map<Scope, ReadonlyMap<string, Value>>();
    const values = new Set<Value>();

    const visitCallable = (value: Extract<Value, { kind: 'closure' | 'closure-set' }>): void => {
      if (value.kind === 'closure-set') {
        for (const fn of value.functions) {
          visitValue(fn);
        }

        return;
      }

      visitScope(value.scope);

      for (const parameter of value.parameters) {
        if (parameter.fallback !== undefined) {
          visitValue(parameter.fallback);
        }
      }
    };

    const visitValue = (value: Value): void => {
      if (values.has(value)) {
        return;
      }

      values.add(value);

      if (value.kind === 'closure' || value.kind === 'closure-set') {
        visitCallable(value);
      } else if (value.kind === 'instance' || value.kind === 'class') {
        for (const method of value.methods.values()) {
          visitValue(method);
        }

        if (value.kind === 'instance' && value.entries instanceof Scope) {
          visitScope(value.entries);
        }
      } else if (value.kind === 'bound-method') {
        visitValue(value.fn);
        visitValue(value.receiver);
      } else if (value.kind === 'method' || value.kind === 'contract-method') {
        visitValue(value.receiver);
      } else if (value.kind === 'list') {
        for (const item of value.items) {
          visitValue(item);
        }
      } else if (value.kind === 'promise') {
        visitValue(value.result);
      } else if (value.kind === 'sequence') {
        visitValue(value.item);
      } else if (value.kind === 'dictionary-view') {
        visitValue(value.receiver);
      } else if (value.kind === 'object') {
        for (const item of value.entries.values()) {
          visitValue(item);
        }
      }
    };

    const visitScope = (scope: Scope): void => {
      if (scopes.has(scope)) {
        return;
      }

      scopes.set(scope, new Map(scope));

      if (scope.parent !== undefined) {
        visitScope(scope.parent);
      }

      for (const value of scope.values()) {
        visitValue(value);
      }
    };

    for (const scope of this.#scopes) {
      visitScope(scope);
    }

    return scopes;
  }

  static restore(snapshot: ScopeSnapshot): void {
    for (const [scope, values] of snapshot) {
      scope.clear();

      for (const [name, value] of values) {
        scope.restoreBinding(name, value);
      }
    }
  }

  join(states: readonly ScopeSnapshot[]): void {
    for (const scope of this.snapshot().keys()) {
      const maps = states.map((state) => state.get(scope) ?? new Map<string, Value>());
      const names = new Set(maps.flatMap((map) => [...map.keys()]));
      scope.clear();

      for (const name of names) {
        scope.restoreBinding(name, joinValues(maps.map((map) => map.get(name) ?? unknown)));
      }
    }
  }
}

export { Scope, Scopes };

export type { ScopeSnapshot };
