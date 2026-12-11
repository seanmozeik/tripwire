---------------------------- MODULE InstallAtomic ----------------------------
EXTENDS Naturals

CONSTANTS
  Calls,          \* Concurrent async calls in the same process, e.g. {c1, c2}
  UniqueTemp      \* FALSE = current `${path}.${pid}.next`; TRUE = unique per-call temp path

VARIABLES
  \* Target config file contents: "orig" | "v1" | "v2" | "partial" (empty/half-written!)
  targetContent,
  \* Temp file contents per temp slot (slot 0 = shared pid slot; slot c = per-call slot)
  tempExists,
  tempContent,
  \* Which temp slot each call uses
  pc

vars == <<targetContent, tempExists, tempContent, pc>>

Slots == IF UniqueTemp THEN Calls ELSE {"shared"}
SlotOf(c) == IF UniqueTemp THEN c ELSE "shared"
PayloadOf(c) == c

TypeOK ==
  /\ targetContent \in Calls \cup {"orig", "partial"}
  /\ tempExists \in [Slots -> BOOLEAN]
  /\ tempContent \in [Slots -> Calls \cup {"none", "partial"}]
  /\ pc \in [Calls -> {"init", "removed", "opened", "written", "done", "failed"}]

Init ==
  /\ targetContent = "orig"
  /\ tempExists = [s \in Slots |-> FALSE]
  /\ tempContent = [s \in Slots |-> "none"]
  /\ pc = [c \in Calls |-> "init"]

\* await rm(pendingPath, { force: true }) (src/lib/install.ts:118)
RemovePending(c) ==
  /\ pc[c] = "init"
  /\ tempExists' = [tempExists EXCEPT ![SlotOf(c)] = FALSE]
  /\ tempContent' = [tempContent EXCEPT ![SlotOf(c)] = "none"]
  /\ pc' = [pc EXCEPT ![c] = "removed"]
  /\ UNCHANGED targetContent

\* await open(pendingPath, 'wx', mode) (src/lib/install.ts:121)
\* Creates an empty ("partial") file if absent, or fails with EEXIST if present.
OpenPending(c) ==
  /\ pc[c] = "removed"
  /\ IF tempExists[SlotOf(c)] THEN
       /\ pc' = [pc EXCEPT ![c] = "failed"]
       /\ UNCHANGED <<targetContent, tempExists, tempContent>>
     ELSE
       /\ tempExists' = [tempExists EXCEPT ![SlotOf(c)] = TRUE]
       /\ tempContent' = [tempContent EXCEPT ![SlotOf(c)] = "partial"]
       /\ pc' = [pc EXCEPT ![c] = "opened"]
       /\ UNCHANGED targetContent

\* await handle.writeFile(text, 'utf8') + close (src/lib/install.ts:122-126)
\* Writes to the open fd; if the path was unlinked and recreated by another call,
\* the fd writes to the unlinked inode, NOT the new path at SlotOf(c)!
WritePending(c) ==
  /\ pc[c] = "opened"
  /\ IF tempExists[SlotOf(c)] /\ tempContent[SlotOf(c)] = "partial" THEN
       tempContent' = [tempContent EXCEPT ![SlotOf(c)] = PayloadOf(c)]
     ELSE
       UNCHANGED tempContent
  /\ pc' = [pc EXCEPT ![c] = "written"]
  /\ UNCHANGED <<targetContent, tempExists>>

\* await rename(pendingPath, publicationPath) (src/lib/install.ts:129)
RenamePending(c) ==
  /\ pc[c] = "written"
  /\ IF tempExists[SlotOf(c)] THEN
       /\ targetContent' = tempContent[SlotOf(c)]
       /\ tempExists' = [tempExists EXCEPT ![SlotOf(c)] = FALSE]
       /\ tempContent' = [tempContent EXCEPT ![SlotOf(c)] = "none"]
       /\ pc' = [pc EXCEPT ![c] = "done"]
     ELSE
       /\ pc' = [pc EXCEPT ![c] = "failed"]
       /\ UNCHANGED <<targetContent, tempExists, tempContent>>

Next ==
  \E c \in Calls :
    \/ RemovePending(c)
    \/ OpenPending(c)
    \/ WritePending(c)
    \/ RenamePending(c)

Spec == Init /\ [][Next]_vars

\* PROMISE: The live config file (settings.json / hooks.json) is NEVER replaced
\* with an empty or half-written file.
NeverPublishesPartial ==
  targetContent /= "partial"

\* PROMISE: No call fails spuriously due to temp-file collision when writing to the same target.
NoSpuriousCollision ==
  \A c \in Calls : pc[c] /= "failed"

=============================================================================
