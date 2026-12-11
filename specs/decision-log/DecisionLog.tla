---------------------------- MODULE DecisionLog ----------------------------
EXTENDS Naturals

CONSTANTS
  Procs,          \* Set of concurrent hook processes, e.g. {p1, p2, p3}
  MaxBytes,       \* Rotation threshold (e.g. 2)
  UseLock         \* FALSE = current src/lib/decision-log.ts; TRUE = non-blocking mkdir lock

VARIABLES
  activeExists,   \* TRUE iff decisions.jsonl exists
  activeInode,    \* Inode number of decisions.jsonl (0 if absent)
  activeSize,     \* Size in records of decisions.jsonl
  archiveExists,  \* TRUE iff decisions.jsonl.1 exists
  archiveSize,    \* Size in records of decisions.jsonl.1
  nextInode,      \* Next fresh inode number
  pc,             \* Program counter per process
  lockHolder      \* "none" or process holding rotation lock

vars == <<activeExists, activeInode, activeSize, archiveExists, archiveSize,
          nextInode, pc, lockHolder>>

TypeOK ==
  /\ activeExists \in BOOLEAN
  /\ activeInode \in Nat
  /\ activeSize \in Nat
  /\ archiveExists \in BOOLEAN
  /\ archiveSize \in Nat
  /\ nextInode \in Nat
  /\ pc \in [Procs -> {"idle", "locked", "needRotate", "readyAppend", "done"}]
  /\ lockHolder \in Procs \cup {"none"}

\* Start with a full log file right at the rotation threshold (size = MaxBytes).
Init ==
  /\ activeExists = TRUE
  /\ activeInode = 1
  /\ activeSize = MaxBytes
  /\ archiveExists = FALSE
  /\ archiveSize = 0
  /\ nextInode = 2
  /\ pc = [p \in Procs |-> "idle"]
  /\ lockHolder = "none"

\* Non-blocking try-lock: mkdirSync(lockDir) succeeds when no one holds it.
AcquireLock(p) ==
  /\ UseLock = TRUE
  /\ pc[p] = "idle"
  /\ lockHolder = "none"
  /\ lockHolder' = p
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize, nextInode>>

\* Non-blocking try-lock: mkdirSync(lockDir) gets EEXIST; skip rotation and append directly.
SkipRotationWhenLocked(p) ==
  /\ UseLock = TRUE
  /\ pc[p] = "idle"
  /\ lockHolder /= "none"
  /\ pc' = [pc EXCEPT ![p] = "readyAppend"]
  /\ UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize, nextInode, lockHolder>>

\* Skip lock when UseLock = FALSE (current src/lib/decision-log.ts:144).
EnterUnlocked(p) ==
  /\ UseLock = FALSE
  /\ pc[p] = "idle"
  /\ pc' = [pc EXCEPT ![p] = "locked"]
  /\ UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize, nextInode, lockHolder>>

\* statSync(file).size >= MAX_LOG_BYTES (src/lib/decision-log.ts:146)
StatLarge(p) ==
  /\ pc[p] = "locked"
  /\ activeExists = TRUE
  /\ activeSize >= MaxBytes
  /\ pc' = [pc EXCEPT ![p] = "needRotate"]
  /\ UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize, nextInode, lockHolder>>

\* statSync(file) missing or size < MAX_LOG_BYTES (src/lib/decision-log.ts:146)
StatSmallOrMissing(p) ==
  /\ pc[p] = "locked"
  /\ (~activeExists \/ activeSize < MaxBytes)
  /\ lockHolder' = IF UseLock THEN "none" ELSE lockHolder
  /\ pc' = [pc EXCEPT ![p] = "readyAppend"]
  /\ UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize, nextInode>>

\* renameSync(file, file + ".1") (src/lib/decision-log.ts:147)
RenameToArchive(p) ==
  /\ pc[p] = "needRotate"
  /\ IF activeExists THEN
       /\ archiveExists' = TRUE
       /\ archiveSize' = activeSize
       /\ activeExists' = FALSE
       /\ activeInode' = 0
       /\ activeSize' = 0
     ELSE
       UNCHANGED <<activeExists, activeInode, activeSize, archiveExists, archiveSize>>
  /\ lockHolder' = IF UseLock THEN "none" ELSE lockHolder
  /\ pc' = [pc EXCEPT ![p] = "readyAppend"]
  /\ UNCHANGED <<nextInode>>

\* appendFileSync(file, line) (src/lib/decision-log.ts:156)
AppendLine(p) ==
  /\ pc[p] = "readyAppend"
  /\ IF activeExists THEN
       /\ activeSize' = activeSize + 1
       /\ UNCHANGED <<activeExists, activeInode, nextInode>>
     ELSE
       /\ activeExists' = TRUE
       /\ activeInode' = nextInode
       /\ activeSize' = 1
       /\ nextInode' = nextInode + 1
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED <<archiveExists, archiveSize, lockHolder>>

Next ==
  \E p \in Procs :
    \/ AcquireLock(p)
    \/ SkipRotationWhenLocked(p)
    \/ EnterUnlocked(p)
    \/ StatLarge(p)
    \/ StatSmallOrMissing(p)
    \/ RenameToArchive(p)
    \/ AppendLine(p)

Spec == Init /\ [][Next]_vars

\* PROMISE 1: Once a full log (>= MaxBytes) has been archived into decisions.jsonl.1,
\* it must NEVER be clobbered by a smaller newly created log file.
NoArchiveClobber ==
  archiveExists => archiveSize >= MaxBytes

\* PROMISE 2: Total records across active + archive never shrink below initial MaxBytes.
NoRecordsLost ==
  activeSize + archiveSize >= MaxBytes

=============================================================================
