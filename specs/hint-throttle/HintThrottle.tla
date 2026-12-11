---------------------------- MODULE HintThrottle ----------------------------
EXTENDS Naturals

CONSTANTS
  Procs,          \* Concurrent hook processes, e.g. {p1, p2}
  Rules,          \* Hint rules, e.g. {r1, r2}
  UseLock         \* FALSE = current src/lib/hint-throttle.ts; TRUE = locked read-modify-write

VARIABLES
  diskState,      \* Set of rules currently persisted in tripwire-hints-<uid>.json
  emitted,        \* Function [Rules -> Nat] counting how many times each rule was emitted
  pc,             \* Program counter per process
  chosenRule,     \* Rule this process is checking
  localSnapshot,  \* State read by this process from disk
  lockHolder      \* "none" or process holding lock

vars == <<diskState, emitted, pc, chosenRule, localSnapshot, lockHolder>>

TypeOK ==
  /\ diskState \subseteq Rules
  /\ emitted \in [Rules -> Nat]
  /\ pc \in [Procs -> {"idle", "locked", "read", "done"}]
  /\ chosenRule \in [Procs -> Rules \cup {"none"}]
  /\ localSnapshot \in [Procs -> SUBSET Rules]
  /\ lockHolder \in Procs \cup {"none"}

Init ==
  /\ diskState = {}
  /\ emitted = [r \in Rules |-> 0]
  /\ pc = [p \in Procs |-> "idle"]
  /\ chosenRule = [p \in Procs |-> "none"]
  /\ localSnapshot = [p \in Procs |-> {}]
  /\ lockHolder = "none"

\* Pick a rule and acquire lock (when UseLock = TRUE).
AcquireLock(p, r) ==
  /\ UseLock = TRUE
  /\ pc[p] = "idle"
  /\ lockHolder = "none"
  /\ lockHolder' = p
  /\ chosenRule' = [chosenRule EXCEPT ![p] = r]
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<diskState, emitted, localSnapshot>>

\* Pick a rule without lock (current src/lib/hint-throttle.ts:91).
EnterUnlocked(p, r) ==
  /\ UseLock = FALSE
  /\ pc[p] = "idle"
  /\ chosenRule' = [chosenRule EXCEPT ![p] = r]
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<diskState, emitted, localSnapshot, lockHolder>>

\* readState(file) (src/lib/hint-throttle.ts:104)
ReadState(p) ==
  /\ pc[p] = "locked"
  /\ localSnapshot' = [localSnapshot EXCEPT ![p] = diskState]
  /\ pc' = [pc EXCEPT ![p] = "read"]
  /\ UNCHANGED <<diskState, emitted, chosenRule, lockHolder>>

\* Check membership; if absent, write new state via rename and emit (src/lib/hint-throttle.ts:106-122).
CheckAndWrite(p) ==
  /\ pc[p] = "read"
  /\ LET r == chosenRule[p] IN
     IF r \in localSnapshot[p] THEN
       /\ UNCHANGED <<diskState, emitted>>
     ELSE
       /\ diskState' = localSnapshot[p] \cup {r}
       /\ emitted' = [emitted EXCEPT ![r] = @ + 1]
  /\ lockHolder' = IF UseLock THEN "none" ELSE lockHolder
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED <<chosenRule, localSnapshot>>

Next ==
  \E p \in Procs :
    \/ (\E r \in Rules : AcquireLock(p, r) \/ EnterUnlocked(p, r))
    \/ ReadState(p)
    \/ CheckAndWrite(p)

Spec == Init /\ [][Next]_vars

\* PROMISE 1: Each hint rule is emitted at most once per session window.
EmitAtMostOnce ==
  \A r \in Rules : emitted[r] <= 1

\* PROMISE 2: Every emitted rule remains recorded on disk (no lost update).
NoLostHintRecord ==
  \A r \in Rules : emitted[r] > 0 => r \in diskState

=============================================================================
