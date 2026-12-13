import type { ArithmeticExpression } from 'unbash';

import { currentEnvironment } from '../environment';
import { directScalar } from './heredoc';
import type { ShellInvocation, ShellWord } from './types';
import { cloneEnvironment, DYNAMIC_VALUE, type Environment } from './values';

// Every fact a dynamic binding keeps beyond its kind is dropped here. A caller that can show the
// fact still holds on every path adds it back.
const dynamicBinding = (word: ShellWord): ShellWord => {
  const {
    inherited: _inherited,
    segmentTemplate: _template,
    candidates: _candidates,
    heredocCandidates: _heredocCandidates,
    listSources: _listSources,
    arrayElements: _arrayElements,
    ...rest
  } = word;

  return { ...rest, kind: 'dynamic', value: DYNAMIC_VALUE };
};

const assignedNameOf = (word: ShellWord): string | undefined =>
  /^(?<name>[A-Za-z_][A-Za-z0-9_]*)/u.exec(
    word.kind === 'literal' ? word.value : word.source.replace(/^['"]/u, ''),
  )?.groups?.['name'];

const sameFacts = (left: ShellWord, right: ShellWord): boolean =>
  left.segmentTemplate === right.segmentTemplate &&
  left.heredocCandidates === right.heredocCandidates &&
  JSON.stringify(left.candidates) === JSON.stringify(right.candidates) &&
  JSON.stringify(left.listSources) === JSON.stringify(right.listSources) &&
  JSON.stringify(left.arrayElements) === JSON.stringify(right.arrayElements);

const sameBinding = (left: ShellWord | undefined, right: ShellWord): boolean =>
  left === right ||
  (left?.kind === 'literal' && right.kind === 'literal' && left.value === right.value) ||
  (left?.kind === 'dynamic' && right.kind === 'dynamic' && sameFacts(left, right));

const MAX_CANDIDATES = 8;

// The values a variable can hold after paths that disagree. A path that never assigned the
// variable leaves it unset (the empty string), unless the hook process itself defines the name:
// then the shell may hold a value that Tripwire cannot see. Any other kind of binding on any
// path makes the join unknown.
const candidateValues = (
  name: string,
  words: readonly (ShellWord | undefined)[],
): readonly string[] | null => {
  const values = new Set<string>();
  const ambient = currentEnvironment();

  for (const word of words) {
    if (word === undefined) {
      if (ambient[name] !== undefined) {
        return null;
      }

      values.add('');
    } else if (word.kind === 'literal') {
      values.add(word.value);
    } else if (word.kind === 'dynamic' && word.candidates !== undefined) {
      for (const value of word.candidates) {
        values.add(value);
      }
    } else {
      return null;
    }
  }

  return values.size > MAX_CANDIDATES ? null : [...values];
};

const joinBinding = (
  name: string,
  word: ShellWord,
  environments: readonly Environment[],
): ShellWord => {
  const words = environments.map((candidate) => candidate.bindings.get(name));

  if (words.every((candidate) => candidate !== undefined && sameBinding(candidate, word))) {
    return word;
  }

  const candidates = word.segmentTemplate === undefined ? candidateValues(name, words) : null;

  if (candidates === null) {
    return dynamicBinding(word);
  }

  const explicit = words.every(
    (item) =>
      item !== undefined &&
      (directScalar(item) || (item.kind === 'dynamic' && item.heredocCandidates === true)),
  );

  return { ...dynamicBinding(word), candidates, ...(explicit && { heredocCandidates: true }) };
};

const joinBindings = (environments: readonly Environment[]): Map<string, ShellWord> => {
  const bindings = new Map<string, ShellWord>();

  for (const environment of environments) {
    for (const [name, word] of environment.bindings) {
      bindings.set(name, joinBinding(name, word, environments));
    }
  }

  return bindings;
};

const bindingsChanged = (
  left: ReadonlyMap<string, ShellWord>,
  right: ReadonlyMap<string, ShellWord>,
): boolean =>
  left.size !== right.size || [...right].some(([name, word]) => !sameBinding(left.get(name), word));

const widenBindings = (environments: readonly Environment[]): Map<string, ShellWord> => {
  const bindings = joinBindings(environments);

  for (const [name, word] of bindings) {
    if (name !== 'HOME' && name !== 'PWD') {
      bindings.set(name, dynamicBinding(word));
    }
  }

  return bindings;
};

const replaceBindings = (
  environment: Environment,
  bindings: ReadonlyMap<string, ShellWord>,
): void => {
  environment.bindings.clear();

  for (const [name, word] of bindings) {
    environment.bindings.set(name, word);
  }
};

// A trusted temp path survives a loop only when every pass kept the same value.
const intersectTemps = (environment: Environment, branches: readonly Environment[]): void => {
  for (const [name, temp] of environment.temps) {
    if (!branches.every((branch) => branch.temps.get(name) === temp)) {
      environment.temps.delete(name);
    }
  }
};

const MAX_LOOP_ROUNDS = 6;

// Replay the body from a loop head that widens only the variables an earlier pass changed. A
// widened variable never becomes known again, so the passes settle. Unsettled loops widen everything.
const visitRepeatedBindings = (
  environment: Environment,
  visit: (iteration: Environment) => void,
): void => {
  const branches = [cloneEnvironment(environment)];
  let head = cloneEnvironment(environment);

  for (let round = 0; round < MAX_LOOP_ROUNDS; round += 1) {
    const outgoing = cloneEnvironment(head);
    visit(outgoing);
    branches.push(outgoing);

    if (!bindingsChanged(head.bindings, outgoing.bindings)) {
      replaceBindings(environment, joinBindings(branches));
      intersectTemps(environment, branches);

      return;
    }

    const previous = head;
    head = cloneEnvironment(outgoing);
    replaceBindings(head, joinBindings([previous, outgoing]));
    head.temps.clear();
  }

  const replay = cloneEnvironment(head);
  replaceBindings(replay, widenBindings(branches));
  replay.temps.clear();
  visit(replay);
  branches.push(replay);
  replaceBindings(environment, joinBindings(branches));
  intersectTemps(environment, branches);
};

const invalidateArithmeticBinding = (
  expression: ArithmeticExpression,
  environment: Environment,
): boolean => {
  if (expression.type === 'ArithmeticGroup') {
    return invalidateArithmeticBinding(expression.expression, environment);
  }

  const name =
    expression.type === 'ArithmeticWord'
      ? /^(?<name>[A-Za-z_][A-Za-z0-9_]*)/u.exec(expression.value)?.groups?.['name']
      : undefined;

  if (name === undefined) {
    return false;
  }

  environment.temps.delete(name);
  environment.bindings.set(name, {
    source: name,
    value: DYNAMIC_VALUE,
    kind: 'dynamic',
    range: { start: expression.pos, end: expression.end },
    quoted: false,
  });

  return true;
};

const restoreDeclaredBinding = (
  invocation: ShellInvocation,
  word: ShellWord,
  previous: ShellWord | undefined,
  environment: Environment,
): void => {
  const name = assignedNameOf(word);

  if (name === undefined) {
    return;
  }

  const scalar = !invocation.flags.some((flag) => /^-[^-]*[aAin]/u.test(flag));

  if (!scalar || word.kind !== 'literal' || word.value.startsWith(`${name}+=`)) {
    environment.bindings.set(name, dynamicBinding(word));
  } else if (word.value.startsWith(`${name}=`)) {
    environment.bindings.set(name, { ...word, value: word.value.slice(name.length + 1) });
  } else if (word.value === name && previous !== undefined) {
    environment.bindings.set(name, previous);
  }
};

const READ_VALUE_FLAGS: ReadonlySet<string> = new Set(['-d', '-i', '-n', '-N', '-p', '-t', '-u']);

const MAPFILE_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-d',
  '-n',
  '-O',
  '-s',
  '-u',
  '-C',
  '-c',
]);

// `read -a name` and `mapfile name` assign the name that follows their options; plain `read`
// assigns every operand.
const arrayOrReadTargets = (invocation: ShellInvocation): readonly ShellWord[] => {
  const targets: ShellWord[] = [];
  const valueFlags = invocation.head === 'read' ? READ_VALUE_FLAGS : MAPFILE_VALUE_FLAGS;

  for (let index = 1; index < invocation.words.length; index += 1) {
    const word = invocation.words[index];

    if (word === undefined) {
      break;
    }

    if (word.value === '--') {
      targets.push(...invocation.words.slice(index + 1));
      break;
    }

    if (invocation.head === 'read' && word.value === '-a') {
      index += 1;
      const target = invocation.words[index];

      if (target !== undefined) {
        targets.push(target);
      }
    } else if (valueFlags.has(word.value)) {
      index += 1;
    } else if (!word.value.startsWith('-') || word.value === '-') {
      targets.push(word);
    }
  }

  return targets;
};

const variableWriteTargets = (invocation: ShellInvocation): readonly ShellWord[] | null => {
  if (invocation.head === 'getopts') {
    const index = invocation.tokens[1] === '--' ? 3 : 2;

    return invocation.words.slice(index, index + 1);
  }

  if (
    invocation.head === 'read' ||
    invocation.head === 'mapfile' ||
    invocation.head === 'readarray'
  ) {
    return arrayOrReadTargets(invocation);
  }

  if (invocation.head !== 'printf') {
    return null;
  }

  const targets: ShellWord[] = [];

  for (let index = 1; index < invocation.words.length; index += 1) {
    const flag = invocation.words[index];

    if (flag === undefined || !flag.value.startsWith('-v')) {
      break;
    }

    if (flag.value === '-v') {
      index += 1;
      const target = invocation.words[index];

      if (target !== undefined) {
        targets.push(target);
      }
    } else {
      targets.push({ ...flag, value: flag.value.slice(2) });
    }
  }

  return targets.length === 0 ? null : targets;
};

export {
  assignedNameOf,
  dynamicBinding,
  invalidateArithmeticBinding,
  joinBindings,
  restoreDeclaredBinding,
  variableWriteTargets,
  visitRepeatedBindings,
};
