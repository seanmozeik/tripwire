// What a `chmod` mode argument changes, in the terms the policy needs. Octal and symbolic modes
// are both parsed; anything else is unclassified and the caller rejects it.

interface ModeEffect {
  /** Sets a setuid, setgid, or sticky bit. */
  readonly special: boolean;
  /** Grants write to others. */
  readonly worldWritable: boolean;
  /** Takes read access from the owner. */
  readonly removesOwnerAccess: boolean;
  /** Only adds execute bits. */
  readonly executeOnly: boolean;
  /** Only narrows access: no special bits, owner keeps read, group and others lose access. */
  readonly restrictive: boolean;
}

const SYMBOLIC_CLAUSE = /^(?<who>[ugoa]*)(?<operations>(?:[-+=][rwxXstugo]*)+)$/u;
const OPERATION = /(?<operator>[-+=])(?<permissions>[rwxXstugo]*)/gu;

const numericEffect = (mode: string): ModeEffect => {
  const [special = 0, owner = 0, , others = 0] = mode.padStart(4, '0').split('').map(Number);

  return {
    special: special !== 0,
    worldWritable: (others & 2) !== 0,
    removesOwnerAccess: (owner & 4) === 0,
    executeOnly: false,
    restrictive: special === 0 && (owner & 4) !== 0 && mode.padStart(4, '0').slice(2) === '00',
  };
};

const operationEffect = (who: string, operator: string, permissions: string): ModeEffect => {
  const adds = operator === '+' || operator === '=';
  const reachesOthers = /[oa]/u.test(who);
  const reachesOwner = who === '' || /[ua]/u.test(who);
  const losesRead = operator === '-' ? permissions.includes('r') : !permissions.includes('r');

  return {
    special: adds && /[st]/u.test(permissions),
    // An explicit `o` or `a` receiver gets write directly; copied bits (`o=u`) may carry it.
    worldWritable: adds && reachesOthers && /[wugo]/u.test(permissions),
    removesOwnerAccess: reachesOwner && operator !== '+' && losesRead,
    executeOnly: operator === '+' && /^[xX]*$/u.test(permissions),
    restrictive: operator === '-' && /^[go]+$/u.test(who),
  };
};

const symbolicEffect = (mode: string): ModeEffect | null => {
  const effects: ModeEffect[] = [];

  for (const clause of mode.split(',')) {
    const parsed = SYMBOLIC_CLAUSE.exec(clause);

    if (parsed === null) {
      return null;
    }

    for (const operation of (parsed.groups?.['operations'] ?? '').matchAll(OPERATION)) {
      effects.push(
        operationEffect(
          parsed.groups?.['who'] ?? '',
          operation.groups?.['operator'] ?? '',
          operation.groups?.['permissions'] ?? '',
        ),
      );
    }
  }

  return {
    special: effects.some((effect) => effect.special),
    worldWritable: effects.some((effect) => effect.worldWritable),
    removesOwnerAccess: effects.some((effect) => effect.removesOwnerAccess),
    executeOnly: effects.every((effect) => effect.executeOnly),
    restrictive: effects.every((effect) => effect.restrictive),
  };
};

const modeEffect = (mode: string): ModeEffect | null =>
  /^[0-7]{1,5}$/u.test(mode) ? numericEffect(mode) : symbolicEffect(mode);

export { modeEffect };

export type { ModeEffect };
