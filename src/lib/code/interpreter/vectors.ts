import { explicitTargets } from '../evaluation/targets';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { valueString } from '../values';

type Vectors = readonly (readonly string[])[];

// The usual case stays a single vector. For literal alternatives, check the
// Cartesian product. Never join argv words into a shell string.
const argumentVectors = (values: readonly Value[]): Vectors => {
  if (values.length > 129) {
    return failInspection('Too many arguments for a child process.');
  }

  if (
    !values.some(
      (item) =>
        item.kind === 'string-set' ||
        item.kind === 'path-set' ||
        ((item.kind === 'string' || item.kind === 'path') && item.targetChoices !== undefined),
    )
  ) {
    return [values.map((item) => valueString(item))];
  }

  let vectors: string[][] = [[]];
  let length = 0;

  for (const arg of values) {
    const items = explicitTargets(arg);

    if (vectors.length * items.length > 16 || items.length === 0) {
      return failInspection('Too many combinations of child arguments.');
    }

    const next: string[][] = [];

    for (const vector of vectors) {
      for (const item of items) {
        length += item.length;

        if (length > 65_536) {
          return failInspection('Child process arguments exceed the value budget.');
        }

        next.push(vector.concat(item));
      }
    }

    vectors = next;
  }

  return vectors;
};

const argvList = (value: Value | undefined): readonly Value[] => {
  if (
    value?.kind !== 'list' ||
    value.opaque === true ||
    value.unordered === true ||
    value.items.length > 128
  ) {
    return failInspection('A child process needs a bounded, ordered argument list.');
  }

  return value.items;
};

const shellVectors = (value: Value | undefined): Vectors => {
  if (value?.kind !== 'string' && value?.kind !== 'string-set') {
    return failInspection('Shell execution needs one resolved command string.');
  }

  const commands = explicitTargets(value);

  if (commands.some((command) => command.length === 0)) {
    return failInspection('Empty child shell command.');
  }

  // Python and Node both default to /bin/sh on POSIX.
  return commands.map((command) => ['/bin/sh', '-c', command]);
};

export { argumentVectors, argvList, shellVectors };

export type { Vectors };
