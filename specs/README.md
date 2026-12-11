# Formal Verification Specs (`everystate`)

TLA+ models for concurrent / stateful Tripwire subsystems, checked with `everystate` (v0.4.6).

## Models

| Spec                               | Code modeled                                              | Promise verified                                                              | Failing mutation                                                        |
| ---------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `decision-log/DecisionLog.tla`     | `src/lib/decision-log.ts` (`rotateIfLarge`, `appendLine`) | `NoArchiveClobber`, `NoRecordsLost` (`Procs = {p1, p2, p3}`, `MaxBytes = 2`)  | `DecisionLogCurrent.cfg` (`UseLock = FALSE`) — exit 12 in 8 states      |
| `install-atomic/InstallAtomic.tla` | `src/lib/install.ts` (`replaceTextAtomically`)            | `NeverPublishesPartial`, `NoSpuriousCollision` (`Calls = {c1, c2}`)           | `InstallAtomicCurrent.cfg` (`UniqueTemp = FALSE`) — exit 12 in 5 states |
| `hint-throttle/HintThrottle.tla`   | `src/lib/hint-throttle.ts` (`shouldEmitHint`)             | `EmitAtMostOnce`, `NoLostHintRecord` (`Procs = {p1, p2}`, `Rules = {r1, r2}`) | `HintThrottleCurrent.cfg` (`UseLock = FALSE`) — exit 12 in 7 states     |

## Run commands

```sh
# Fixed models (expect exit 0)
everystate -config specs/decision-log/DecisionLogFixed.cfg specs/decision-log/DecisionLog.tla
everystate -config specs/install-atomic/InstallAtomicFixed.cfg specs/install-atomic/InstallAtomic.tla
everystate -config specs/hint-throttle/HintThrottleFixed.cfg specs/hint-throttle/HintThrottle.tla

# Failing pre-fix models (expect exit 12)
everystate -config specs/decision-log/DecisionLogCurrent.cfg specs/decision-log/DecisionLog.tla
everystate -config specs/install-atomic/InstallAtomicCurrent.cfg specs/install-atomic/InstallAtomic.tla
everystate -config specs/hint-throttle/HintThrottleCurrent.cfg specs/hint-throttle/HintThrottle.tla
```

## Assumptions & limitations

- POSIX atomic `mkdir(2)` for lock directories and atomic `rename(2)` on the same filesystem.
- Process crashes while holding a lock directory are recovered via mtime-based stale-lock reclamation (`10s` for `decision-log`, `5s` for `hint-throttle`), which is outside the untimed safety models above.
- Models verify the interleaving protocols at the stated small bounds, not arbitrary filesystem corruption or clock skew.
