import { joinedDirectories } from '../../working-directories';
import { failInspection } from '../syntax';
import type { Value } from '../types';
import { valueString } from '../values';

// Imports and process directory changes redirect subsequent operations.
// Preserve both explicit destinations for those changes, even when a scalar
// comparison can select a precise string for ordinary data computations.
const withTargetChoices = (chosen: Value, other: Value): Value => {
  if (
    (chosen.kind !== 'string' && chosen.kind !== 'path') ||
    (other.kind !== 'string' && other.kind !== 'path') ||
    chosen === other
  ) {
    return chosen;
  }

  const locations = joinedDirectories([
    chosen.targetChoices === undefined ? valueString(chosen) : chosen.targetChoices,
    other.targetChoices === undefined ? valueString(other) : other.targetChoices,
  ]);

  return typeof locations === 'string' ? chosen : { ...chosen, targetChoices: locations };
};

const explicitTargets = (value: Value | undefined): readonly string[] => {
  if ((value?.kind === 'string' || value?.kind === 'path') && value.targetChoices !== undefined) {
    return value.targetChoices ?? failInspection('Too many explicit target choices.');
  }

  if (value?.kind === 'string-set') {
    return value.values;
  }

  return value?.kind === 'path-set' ? value.paths : [valueString(value)];
};

export { explicitTargets, withTargetChoices };
