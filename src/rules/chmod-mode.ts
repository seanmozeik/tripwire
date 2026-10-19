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
  /** Only narrows access: no special bits, group and others lose access, and the owner keeps it. */
  readonly restrictive: boolean;
  /** The owner's permission bits of an octal mode; null for a symbolic mode that leaves them. */
  readonly ownerBits: number | null;
}

const SYMBOLIC_CLAUSE = /^(?<who>[ugoa]*)(?<operations>(?:[-+=][rwxXstugo]*)+)$/u;
const OPERATION = /(?<operator>[-+=])(?<permissions>[rwxXstugo]*)/gu;

// Five digits are legal: `04755` is `4755`, and `00777` is `777`. A value above 07777 is not a mode
// any `chmod` accepts, so it counts as a special mode and is refused.
const numericEffect = (mode: string): ModeEffect => {
  const value = Number.parseInt(mode, 8);
  const special = value > 0o7777 || (value & 0o7000) !== 0;
  const owner = (value >> 6) & 7;
  const group = (value >> 3) & 7;
  const others = value & 7;

  return {
    special,
    worldWritable: (others & 2) !== 0,
    removesOwnerAccess: (owner & 4) === 0,
    executeOnly: false,
    // Owner keeps read and write; group and others lose everything. Modes 400 and 500 take the
    // owner's write bit away, which can lock a project out of its own files.
    restrictive: !special && (owner & 6) === 6 && group === 0 && others === 0,
    ownerBits: owner,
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
    ownerBits: null,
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
    ownerBits: null,
  };
};

const modeEffect = (mode: string): ModeEffect | null =>
  /^[0-7]{1,5}$/u.test(mode) ? numericEffect(mode) : symbolicEffect(mode);

export { modeEffect };

export type { ModeEffect };
