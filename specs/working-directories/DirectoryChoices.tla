-------------------------- MODULE DirectoryChoices --------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Dirs, Forbidden, Limit, ObserveMoves
VARIABLES phase, live, candidates, reached, saved, required, checked, allowed
vars == <<phase, live, candidates, reached, saved, required, checked, allowed>>

\* The reference semantics retain every concrete possibility. "?" stands for
\* an unresolvable input. The implementation's empty set represents unknown.
All == Dirs \cup {"?"}
Safe == Dirs \ Forbidden
Fits(s) == s \subseteq Dirs /\ Cardinality(s) <= Limit
Merge(a,b) == IF a = {} \/ b = {} \/ Cardinality(a \cup b) > Limit
              THEN {} ELSE a \cup b

TypeOK ==
  /\ phase \in {"body", "normal", "handler"}
  /\ live \subseteq All /\ live # {}
  /\ reached \subseteq All /\ live \subseteq reached
  /\ candidates \subseteq Dirs /\ saved \subseteq Dirs
  /\ Cardinality(candidates) <= Limit /\ Cardinality(saved) <= Limit
  /\ required \subseteq All /\ checked \subseteq Dirs
  /\ allowed \in BOOLEAN

Init ==
  /\ phase = "body"
  /\ \E d \in All :
       /\ live = {d} /\ reached = {d}
       /\ candidates = (IF d = "?" THEN {} ELSE {d})
       /\ saved = candidates
  /\ required = {} /\ checked = {} /\ allowed = FALSE

\* A successful absolute change replaces the live set. A branch can also
\* retain the prior locations. ExceptionPaths observes each intermediate set.
Change(d, branch) ==
  /\ phase = "body"
  /\ live' = (IF branch THEN live \cup {d} ELSE {d})
  /\ reached' = reached \cup live'
  /\ LET target == IF d = "?" THEN {} ELSE {d}
         step == IF branch THEN Merge(candidates, target) ELSE target
     IN /\ candidates' = step
        /\ saved' = (IF ObserveMoves THEN Merge(saved, step) ELSE saved)
  /\ UNCHANGED <<phase, required, checked, allowed>>

\* One relative operation. The handler may see any prefix, including entry.
Inspect(catch) ==
  /\ phase = "body"
  /\ phase' = (IF catch THEN "handler" ELSE "normal")
  /\ required' = (IF catch THEN reached ELSE live)
  /\ checked' = (IF catch THEN saved ELSE candidates)
  /\ allowed' = (checked' # {} /\ checked' \subseteq Safe)
  /\ UNCHANGED <<live, candidates, reached, saved>>

Next ==
  \/ \E d \in All, branch \in BOOLEAN : Change(d, branch)
  \/ \E catch \in BOOLEAN : Inspect(catch)

Spec == Init /\ [][Next]_vars

NoUnsafeAllowance == allowed => required \subseteq Safe
NoSkippedDirectory == checked = {} \/ required \subseteq checked
ExactWithinLimit == Fits(required) => checked = required
NoUnnecessaryDenial == required # {} /\ Fits(required) /\ required \subseteq Safe => allowed
=============================================================================
