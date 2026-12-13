import { types } from 'node:util';

import { Schema } from 'effect';

import { data } from '../data';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { textValue } from '../values';

interface InspectionContext {
  /** Exact JSON entries from the host's current Code Mode store.
   * Never fill this from a model's tool input or from previous hook attempts.
   */
  readonly codeModeStore?: ReadonlyMap<string, unknown> | undefined;
}

const storedString = Schema.is(Schema.String);
const storedBoolean = Schema.is(Schema.Boolean);
const storedInteger = Schema.is(Schema.Int);

type StoredObject = Readonly<Record<string, unknown>>;

const storedObject = (input: unknown): input is StoredObject | readonly unknown[] => {
  if (input === null || typeof input !== 'object' || types.isProxy(input)) {
    return false;
  }

  const prototype: unknown = Object.getPrototypeOf(input);

  return Array.isArray(input)
    ? prototype === Array.prototype && input.length <= 128
    : prototype === null || prototype === Object.prototype;
};

// This is a snapshot of JSON data, not an object deserializer. Inspect only
// requested keys and never invoke a proxy, accessor or user converter.
class HostValues {
  readonly #store: InspectionContext['codeModeStore'];
  readonly #values = new Map<string, Value>();
  #remaining = 2048;
  #characters = 65_536;

  constructor(store: InspectionContext['codeModeStore']) {
    this.#store = store;
  }

  get(key: string): Value {
    if (this.#store === undefined) {
      return data;
    }

    const cached = this.#values.get(key);

    if (cached !== undefined) {
      return cached;
    }

    if (types.isProxy(this.#store) || !types.isMap(this.#store)) {
      return failInspection('Expected an immutable snapshot of the Code Mode store.');
    }

    const raw: unknown = Map.prototype.get.call(this.#store, key);
    const value = this.#convert(raw, 0);
    this.#values.set(key, value);

    return value;
  }

  #charge(size: number): void {
    this.#characters -= size;

    if (this.#characters < 0) {
      failInspection('Stored strings exceed the source budget.');
    }
  }

  #convert(input: unknown, depth: number): Value {
    this.#remaining -= 1;

    if (this.#remaining < 0 || depth > 32) {
      return failInspection('The Code Mode store exceeds the inspection budget.');
    }

    if (storedString(input)) {
      this.#charge(input.length);

      return textValue(input);
    }

    if (storedBoolean(input)) {
      return { kind: 'boolean', value: input };
    }

    if (storedInteger(input) && Number.isSafeInteger(input)) {
      return { kind: 'number', value: input };
    }

    return storedObject(input) ? this.#container(input, depth) : data;
  }

  #container(input: StoredObject | readonly unknown[], depth: number): Value {
    const keys = Reflect.ownKeys(input);

    if (Array.isArray(input)) {
      return this.#array(input, keys, depth);
    }

    if (keys.length > 128) {
      return data;
    }

    return this.#record(input, keys, depth);
  }

  #array(input: readonly unknown[], keys: readonly PropertyKey[], depth: number): Value {
    if (keys.length !== input.length + 1 || keys.at(-1) !== 'length') {
      return data;
    }

    const items: Value[] = [];

    for (let i = 0; i < input.length; i += 1) {
      if (keys[i] !== String(i)) {
        return data;
      }

      items.push(this.#property(input, String(i), depth));
    }

    return { kind: 'list', items };
  }

  #record(
    input: StoredObject | readonly unknown[],
    keys: readonly PropertyKey[],
    depth: number,
  ): Value {
    const entries = new Map<string, Value>();

    for (const name of keys) {
      if (!storedString(name) || name === '__proto__') {
        return data;
      }

      this.#charge(name.length);
      entries.set(name, this.#property(input, name, depth));
    }

    return { kind: 'object', entries };
  }

  #property(input: StoredObject | readonly unknown[], key: string, depth: number): Value {
    const desc = Object.getOwnPropertyDescriptor(input, key);

    if (desc?.enumerable !== true || !Object.hasOwn(desc, 'value')) {
      return data;
    }

    return this.#convert(desc.value, depth + 1);
  }
}

// This prefix cannot occur in a JS identifier. The fact lives in the
// analyzer's branch snapshot and is never recovered from another decision.
const cellName = (key: string): string | null => (key.length <= 1024 ? `\0code-mode:${key}` : null);

export { cellName, HostValues };

export type { InspectionContext };
