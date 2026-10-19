import type { ShellInvocation } from '../lib/bash';
import type { Decision } from '../lib/decision';
import { chmodDecision } from './chmod-policy';
import { ddDecision } from './dd-policy';
import { ownershipOrMaskDecision } from './write/ownership';

/** Mode and raw-write policy for `chmod` and `dd`; null when the command is neither or passes. */
const chmodDdDecision = (seg: ShellInvocation): Decision | null => {
  if (seg.head === 'chmod') {
    return chmodDecision(seg);
  }

  return seg.head === 'dd' ? ddDecision(seg) : ownershipOrMaskDecision(seg);
};

export { chmodDdDecision };
