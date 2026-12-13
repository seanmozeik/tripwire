# Formal Verification Specs (`everystate`)

TLA+ models for concurrent / stateful Tripwire subsystems, checked with `everystate` (v0.4.6).

## Models

| Spec                               | Code modeled                                              | Promise verified                                                              | Failing mutation                                                        |
| ---------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `decision-log/DecisionLog.tla`     | `src/lib/decision-log.ts` (`rotateIfLarge`, `appendLine`) | `NoArchiveClobber`, `NoRecordsLost` (`Procs = {p1, p2, p3}`, `MaxBytes = 2`)  | `DecisionLogCurrent.cfg` (`UseLock = FALSE`) — exit 12 in 8 states      |
| `install-atomic/InstallAtomic.tla` | `src/lib/install.ts` (`replaceTextAtomically`)            | `NeverPublishesPartial`, `NoSpuriousCollision` (`Calls = {c1, c2}`)           | `InstallAtomicCurrent.cfg` (`UniqueTemp = FALSE`) — exit 12 in 5 states |
| `hint-throttle/HintThrottle.tla`   | `src/lib/hint-throttle.ts` (`shouldEmitHint`)             | `EmitAtMostOnce`, `NoLostHintRecord` (`Procs = {p1, p2}`, `Rules = {r1, r2}`) | `HintThrottleCurrent.cfg` (`UseLock = FALSE`) — exit 12 in 7 states     |

## Inline working directories

`working-directories/DirectoryChoices.tla` compares a bounded set of working directories against the concrete locations that a normal statement or an exception handler could observe. `Change` models an absolute directory change or a branch that can skip it. `Merge` corresponds to `joinedDirectories` in `src/lib/working-directories.ts`. The saved set tracks `ExceptionPaths.capture` and `changeDirectory` in `src/lib/code/evaluation/exceptions.ts`. `Inspect` models a relative operation checked by `recordOperation` and the inline policy.

The model covers four locations, including one forbidden location, plus an unknown input. Its limit of three forces an overflow. Tripwire's limit is 16. The model assumes stable directories and a fixed policy verdict for each location. Filesystem races, parsing and path canonicalization are outside the model.

With `ObserveMoves = TRUE`, everystate 0.4.6 checked 633 distinct states. The broken variant keeps only the entry directory for a handler. It violates `NoUnsafeAllowance` when the program enters a protected directory and the handler then checks a relative deletion. The generated tests in `test/inline/evaluation/exception-model.test.ts` compare 432 Python and JavaScript programs with an independent set of possible directories for success, exception and cleanup paths.

## Run commands

```sh
# Fixed models (expect exit 0)
everystate -config specs/working-directories/DirectoryChoicesFixed.cfg specs/working-directories/DirectoryChoices.tla
everystate -config specs/decision-log/DecisionLogFixed.cfg specs/decision-log/DecisionLog.tla
everystate -config specs/install-atomic/InstallAtomicFixed.cfg specs/install-atomic/InstallAtomic.tla
everystate -config specs/hint-throttle/HintThrottleFixed.cfg specs/hint-throttle/HintThrottle.tla

# Failing pre-fix models (expect exit 12)
everystate -config specs/working-directories/DirectoryChoicesBroken.cfg specs/working-directories/DirectoryChoices.tla
everystate -config specs/decision-log/DecisionLogCurrent.cfg specs/decision-log/DecisionLog.tla
everystate -config specs/install-atomic/InstallAtomicCurrent.cfg specs/install-atomic/InstallAtomic.tla
everystate -config specs/hint-throttle/HintThrottleCurrent.cfg specs/hint-throttle/HintThrottle.tla
```

## Assumptions & limitations

- POSIX atomic `mkdir(2)` for lock directories and atomic `rename(2)` on the same filesystem.
- Process crashes while holding a lock directory are recovered via mtime-based stale-lock reclamation (`10s` for `decision-log`, `5s` for `hint-throttle`), which is outside the untimed safety models above.
- Models verify the interleaving protocols at the stated small bounds, not arbitrary filesystem corruption or clock skew.
