import type { SyntaxNode } from '@lezer/common';

import { environmentName } from '../builtins';
import type { ControlContext } from '../control';
import { data, isData, requireData } from '../data';
import { constructedPath } from '../filesystem/path-values';
import { literalSum } from '../literal-data';
import { integerExpression, scalarTruth, shortCircuit } from '../literals/indices';
import { setCandidates } from '../python/sets';
import { children, failInspection } from '../syntax';
import type { CodeLanguage, Value } from '../types';
import { combinedChoice, joinValues } from './choices';
import { opaqueView, possibleItem } from './references';
import { withTargetChoices } from './targets';

const isEnvironmentMembership = (container: Value, operator: string): boolean =>
  container.kind === 'symbol' &&
  container.name === 'os.environ' &&
  ['in', 'not'].includes(operator);

// Membership tests read only whether a name is set, never its value. A JavaScript environment
// object is judged by name, so only an accepted literal name may be tested.
const environmentMembership = (key: Value, container: Value, operator: string): Value | null => {
  if (isEnvironmentMembership(container, operator)) {
    requireData([key]);

    return data;
  }

  if (container.kind === 'environment' && operator === 'in') {
    environmentName(key);

    return data;
  }

  return null;
};

const conditionalValue = (
  node: SyntaxNode,
  language: CodeLanguage,
  context: ControlContext,
  containers?: (left: Value, right: Value) => Value,
): Value => {
  const fields = children(node);

  const [yes, keyword, condition, otherwise, no] =
    language === 'python' ? fields : [fields[2], fields[1], fields[0], fields[3], fields[4]];

  if (
    (language === 'python' && (keyword?.name !== 'if' || otherwise?.name !== 'else')) ||
    yes === undefined ||
    condition === undefined ||
    no === undefined
  ) {
    return failInspection('Unsupported conditional expression.');
  }

  const predicate = context.evaluate(condition);
  requireData([predicate]);
  const before = context.snapshot();
  const a = context.evaluate(yes);
  const yesState = context.snapshot();
  context.restore(before);
  const b = context.evaluate(no);
  context.join([yesState, context.snapshot()]);

  const truth = scalarTruth(predicate);

  if (truth !== undefined) {
    return truth ? withTargetChoices(a, b) : withTargetChoices(b, a);
  }

  if (containers !== undefined && (a.kind === 'list' || a.kind === 'object') && a.kind === b.kind) {
    return containers(a, b);
  }

  return joinValues([a, b]);
};

const binaryValue = (a: Value, operator: string, b: Value, language: CodeLanguage): Value => {
  if (a.kind === 'string' && b.kind === 'string' && ['==', '===', '!=', '!=='].includes(operator)) {
    return { kind: 'boolean', value: (a.value === b.value) !== operator.startsWith('!') };
  }

  const membership =
    (a.kind === 'number' && b.kind === 'number'
      ? integerExpression(a.value, operator, b.value)
      : null) ??
    shortCircuit(a, operator, b) ??
    environmentMembership(a, b, operator) ??
    combinedChoice(a, operator, b);

  if (membership !== null) {
    return membership;
  }

  if (operator === '+') {
    const combined = literalSum(a, b, language);

    if (combined !== null) {
      return combined;
    }
  }

  if (a.kind === 'opaque-path' && operator === '/') {
    requireData([b]);

    return a;
  }

  if (a.kind === 'path' && operator === '/') {
    return constructedPath([a, b]);
  }

  if (isData(a) && isData(b)) {
    return inertResult(a, b, operator, language);
  }

  return failInspection('Dynamic operators are not inspected.');
};

const inertResult = (a: Value, b: Value, operator: string, language: CodeLanguage): Value => {
  if (a.kind === 'bytes' && b.kind === 'bytes') {
    return { kind: 'bytes' };
  }

  if (language === 'python' && ['-', '&', '|', '^'].includes(operator)) {
    const candidates = setCandidates(operator, [a, b]);

    if (candidates !== null) {
      return candidates;
    }
  }

  return language === 'python' && ['+', '*', '|'].includes(operator)
    ? opaqueView(a, [possibleItem(b)])
    : data;
};

export { binaryValue, conditionalValue };
