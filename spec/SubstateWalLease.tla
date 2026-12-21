------------------------- MODULE SubstateWalLease -------------------------
(*
  Formal TLA+ safety specification for substate's crash-safe WAL, monotonic
  fencing tokens, subgraph leases, Stripe-style idempotency keys, and Mode 1
  observer/reconciler protocol.

  Mirrors executable invariants in:
    - src/engine/executor.zig
    - src/engine/reconciler.zig
    - src/engine/observer.zig
    - src/tests/prop_wal_lease.zig
*)

EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Nodes,          \* Set of infrastructure resource node IDs
    Runners,        \* Set of concurrent CLI/CI apply runners
    LeaseTTL,       \* Short lease & IN_PROGRESS idempotency TTL (e.g. 30s)
    RetentionTTL,   \* Completed idempotency replay retention TTL (e.g. 86400s)
    MaxClock        \* Bounded model-checking horizon

VARIABLES
    clock,          \* Monotonic logical clock (seconds)
    fencingSeq,     \* Global monotonic fencing token counter
    nodeStatus,     \* [Nodes -> {"CLEAN", "IN_FLIGHT", "DRIFTED", "RECONCILE_NEEDED"}]
    nodeFence,      \* [Nodes -> Nat] highest committed/active fencing token
    nodeVersion,    \* [Nodes -> Nat] logical cloud state version committed to GraphStore
    cloudVersion,   \* [Nodes -> Nat] real remote cloud resource version
    leaseOwner,     \* [Nodes -> Runners \cup {"NONE"}]
    leaseToken,     \* [Nodes -> Nat]
    leaseExpiry,    \* [Nodes -> Nat]
    walOpen,        \* [Nodes -> BOOLEAN] whether an incomplete wal_intents row exists
    runnerToken,    \* [Runners -> Nat] fencing token held by each runner (0 if none)
    runnerPhase,    \* [Runners -> {"IDLE", "LEASED", "IN_FLIGHT", "APPLIED", "CRASHED"}]
    runnerTarget,   \* [Runners -> Nodes \cup {"NONE"}]
    idemStatus,     \* {"NONE", "IN_PROGRESS", "COMPLETED", "FAILED"}
    idemOwner,      \* Runners \cup {"NONE"}
    idemExpiry      \* Nat

vars == <<clock, fencingSeq, nodeStatus, nodeFence, nodeVersion, cloudVersion,
          leaseOwner, leaseToken, leaseExpiry, walOpen, runnerToken,
          runnerPhase, runnerTarget, idemStatus, idemOwner, idemExpiry>>

LeaseActive(n) == leaseOwner[n] /= "NONE" /\ leaseExpiry[n] > clock

TypeOK ==
    /\ clock \in 0..MaxClock
    /\ fencingSeq \in Nat
    /\ nodeStatus \in [Nodes -> {"CLEAN", "IN_FLIGHT", "DRIFTED", "RECONCILE_NEEDED"}]
    /\ nodeFence \in [Nodes -> Nat]
    /\ nodeVersion \in [Nodes -> Nat]
    /\ cloudVersion \in [Nodes -> Nat]
    /\ leaseOwner \in [Nodes -> Runners \cup {"NONE"}]
    /\ leaseToken \in [Nodes -> Nat]
    /\ leaseExpiry \in [Nodes -> Nat]
    /\ walOpen \in [Nodes -> BOOLEAN]
    /\ runnerToken \in [Runners -> Nat]
    /\ runnerPhase \in [Runners -> {"IDLE", "LEASED", "IN_FLIGHT", "APPLIED", "CRASHED"}]
    /\ runnerTarget \in [Runners -> Nodes \cup {"NONE"}]
    /\ idemStatus \in {"NONE", "IN_PROGRESS", "COMPLETED", "FAILED"}
    /\ idemOwner \in Runners \cup {"NONE"}
    /\ idemExpiry \in Nat

Init ==
    /\ clock = 0
    /\ fencingSeq = 0
    /\ nodeStatus = [n \in Nodes |-> "CLEAN"]
    /\ nodeFence = [n \in Nodes |-> 0]
    /\ nodeVersion = [n \in Nodes |-> 0]
    /\ cloudVersion = [n \in Nodes |-> 0]
    /\ leaseOwner = [n \in Nodes |-> "NONE"]
    /\ leaseToken = [n \in Nodes |-> 0]
    /\ leaseExpiry = [n \in Nodes |-> 0]
    /\ walOpen = [n \in Nodes |-> FALSE]
    /\ runnerToken = [r \in Runners |-> 0]
    /\ runnerPhase = [r \in Runners |-> "IDLE"]
    /\ runnerTarget = [r \in Runners |-> "NONE"]
    /\ idemStatus = "NONE"
    /\ idemOwner = "NONE"
    /\ idemExpiry = 0

\* 1. Acquire exclusive lease on node n if no non-expired lease holds n.
AcquireLease(r, n) ==
    /\ runnerPhase[r] = "IDLE"
    /\ ~LeaseActive(n)
    /\ LET tok == fencingSeq + 1 IN
       /\ fencingSeq' = tok
       /\ leaseOwner' = [leaseOwner EXCEPT ![n] = r]
       /\ leaseToken' = [leaseToken EXCEPT ![n] = tok]
       /\ leaseExpiry' = [leaseExpiry EXCEPT ![n] = clock + LeaseTTL]
       /\ nodeFence' = [nodeFence EXCEPT ![n] = IF tok > nodeFence[n] THEN tok ELSE nodeFence[n]]
       /\ runnerToken' = [runnerToken EXCEPT ![r] = tok]
       /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "LEASED"]
       /\ runnerTarget' = [runnerTarget EXCEPT ![r] = n]
    /\ UNCHANGED <<clock, nodeStatus, nodeVersion, cloudVersion, walOpen,
                   idemStatus, idemOwner, idemExpiry>>

\* 2. WAL Step 1: Atomically mark IN_FLIGHT and open WAL intent under fencing token.
BeginApplyIntent(r) ==
    /\ runnerPhase[r] = "LEASED"
    /\ LET n == runnerTarget[r] IN
       /\ leaseOwner[n] = r
       /\ leaseToken[n] = runnerToken[r]
       /\ LeaseActive(n)
       /\ nodeStatus' = [nodeStatus EXCEPT ![n] = "IN_FLIGHT"]
       /\ walOpen' = [walOpen EXCEPT ![n] = TRUE]
       /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "IN_FLIGHT"]
    /\ UNCHANGED <<clock, fencingSeq, nodeFence, nodeVersion, cloudVersion,
                   leaseOwner, leaseToken, leaseExpiry, runnerToken,
                   runnerTarget, idemStatus, idemOwner, idemExpiry>>

\* 3. WAL Step 2: Mutate remote cloud resource (may race with lease expiry -> zombie!).
ApplyCloud(r) ==
    /\ runnerPhase[r] = "IN_FLIGHT"
    /\ LET n == runnerTarget[r] IN
       /\ cloudVersion' = [cloudVersion EXCEPT ![n] = @ + 1]
       /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "APPLIED"]
    /\ UNCHANGED <<clock, fencingSeq, nodeStatus, nodeFence, nodeVersion,
                   leaseOwner, leaseToken, leaseExpiry, walOpen, runnerToken,
                   runnerTarget, idemStatus, idemOwner, idemExpiry>>

\* 4. WAL Step 3 (Success): Fenced commit ONLY if fencing token still matches nodeFence[n].
CommitApplyIntent(r) ==
    /\ runnerPhase[r] = "APPLIED"
    /\ LET n == runnerTarget[r] IN
       /\ runnerToken[r] = nodeFence[n]
       /\ nodeStatus' = [nodeStatus EXCEPT ![n] = "CLEAN"]
       /\ nodeVersion' = [nodeVersion EXCEPT ![n] = cloudVersion[n]]
       /\ walOpen' = [walOpen EXCEPT ![n] = FALSE]
       /\ leaseOwner' = [leaseOwner EXCEPT ![n] = IF leaseOwner[n] = r THEN "NONE" ELSE leaseOwner[n]]
       /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "IDLE"]
       /\ runnerTarget' = [runnerTarget EXCEPT ![r] = "NONE"]
       /\ runnerToken' = [runnerToken EXCEPT ![r] = 0]
    /\ UNCHANGED <<clock, fencingSeq, nodeFence, cloudVersion, leaseToken,
                   leaseExpiry, idemStatus, idemOwner, idemExpiry>>

\* 5. WAL Step 3 (Partial provider error): Atomically persist RECONCILE_NEEDED (NEVER passes through CLEAN!).
PartialApplyFailure(r) ==
    /\ runnerPhase[r] = "APPLIED"
    /\ LET n == runnerTarget[r] IN
       /\ runnerToken[r] = nodeFence[n]
       /\ nodeStatus' = [nodeStatus EXCEPT ![n] = "RECONCILE_NEEDED"]
       /\ nodeVersion' = [nodeVersion EXCEPT ![n] = cloudVersion[n]]
       /\ walOpen' = [walOpen EXCEPT ![n] = FALSE]
       /\ leaseOwner' = [leaseOwner EXCEPT ![n] = IF leaseOwner[n] = r THEN "NONE" ELSE leaseOwner[n]]
       /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "IDLE"]
       /\ runnerTarget' = [runnerTarget EXCEPT ![r] = "NONE"]
       /\ runnerToken' = [runnerToken EXCEPT ![r] = 0]
    /\ UNCHANGED <<clock, fencingSeq, nodeFence, cloudVersion, leaseToken,
                   leaseExpiry, idemStatus, idemOwner, idemExpiry>>

\* 6. Crash/SIGKILL a runner at any leased/in-flight/applied step (lease expires naturally at LeaseTTL).
CrashRunner(r) ==
    /\ runnerPhase[r] \in {"LEASED", "IN_FLIGHT", "APPLIED"}
    /\ runnerPhase' = [runnerPhase EXCEPT ![r] = "CRASHED"]
    /\ UNCHANGED <<clock, fencingSeq, nodeStatus, nodeFence, nodeVersion,
                   cloudVersion, leaseOwner, leaseToken, leaseExpiry, walOpen,
                   runnerToken, runnerTarget, idemStatus, idemOwner, idemExpiry>>

\* 7. Startup reconciliation recovers any expired IN_FLIGHT or RECONCILE_NEEDED node.
ReconcileExpired(n) ==
    /\ nodeStatus[n] \in {"IN_FLIGHT", "RECONCILE_NEEDED"}
    /\ ~LeaseActive(n)
    /\ LET tok == fencingSeq + 1 IN
       /\ fencingSeq' = tok
       /\ nodeFence' = [nodeFence EXCEPT ![n] = tok]
       /\ nodeVersion' = [nodeVersion EXCEPT ![n] = cloudVersion[n]]
       /\ nodeStatus' = [nodeStatus EXCEPT ![n] = "CLEAN"]
       /\ walOpen' = [walOpen EXCEPT ![n] = FALSE]
       /\ leaseOwner' = [leaseOwner EXCEPT ![n] = "NONE"]
    /\ UNCHANGED <<clock, cloudVersion, leaseToken, leaseExpiry, runnerToken,
                   runnerPhase, runnerTarget, idemStatus, idemOwner, idemExpiry>>

\* 8. Out-of-band observer sweep marks CLEAN nodes DRIFTED, NEVER clobbering IN_FLIGHT or leased nodes.
ObserverDetectDrift(n) ==
    /\ nodeStatus[n] = "CLEAN"
    /\ ~LeaseActive(n)
    /\ nodeStatus' = [nodeStatus EXCEPT ![n] = "DRIFTED"]
    /\ UNCHANGED <<clock, fencingSeq, nodeFence, nodeVersion, cloudVersion,
                   leaseOwner, leaseToken, leaseExpiry, walOpen, runnerToken,
                   runnerPhase, runnerTarget, idemStatus, idemOwner, idemExpiry>>

\* 9. Stripe idempotency begin (acquires if NONE, FAILED, or expired IN_PROGRESS/COMPLETED).
IdemBegin(r) ==
    /\ idemStatus = "NONE" \/ idemStatus = "FAILED" \/ clock >= idemExpiry
    /\ idemStatus' = "IN_PROGRESS"
    /\ idemOwner' = r
    /\ idemExpiry' = clock + LeaseTTL
    /\ UNCHANGED <<clock, fencingSeq, nodeStatus, nodeFence, nodeVersion,
                   cloudVersion, leaseOwner, leaseToken, leaseExpiry, walOpen,
                   runnerToken, runnerPhase, runnerTarget>>

IdemComplete(r) ==
    /\ idemStatus = "IN_PROGRESS"
    /\ idemOwner = r
    /\ idemStatus' = "COMPLETED"
    /\ idemExpiry' = clock + RetentionTTL
    /\ UNCHANGED <<clock, fencingSeq, nodeStatus, nodeFence, nodeVersion,
                   cloudVersion, leaseOwner, leaseToken, leaseExpiry, walOpen,
                   runnerToken, runnerPhase, runnerTarget, idemOwner>>

AdvanceClock ==
    /\ clock < MaxClock
    /\ clock' = clock + 1
    /\ UNCHANGED <<fencingSeq, nodeStatus, nodeFence, nodeVersion, cloudVersion,
                   leaseOwner, leaseToken, leaseExpiry, walOpen, runnerToken,
                   runnerPhase, runnerTarget, idemStatus, idemOwner, idemExpiry>>

Next ==
    \/ AdvanceClock
    \/ \E r \in Runners, n \in Nodes : AcquireLease(r, n)
    \/ \E r \in Runners :
        \/ BeginApplyIntent(r)
        \/ ApplyCloud(r)
        \/ CommitApplyIntent(r)
        \/ PartialApplyFailure(r)
        \/ CrashRunner(r)
        \/ IdemBegin(r)
        \/ IdemComplete(r)
    \/ \E n \in Nodes : ReconcileExpired(n) \/ ObserverDetectDrift(n)

Spec == Init /\ [][Next]_vars

\* ==================== SAFETY INVARIANTS ====================

\* Inv 1: Every active lease token never exceeds the global monotonic fencingSeq.
FencingBounded ==
    \A n \in Nodes : nodeFence[n] <= fencingSeq /\ leaseToken[n] <= fencingSeq

\* Inv 2: Any runner actively executing an apply has opened a WAL intent on its target.
WalMatchesInFlight ==
    \A r \in Runners :
        (runnerPhase[r] = "IN_FLIGHT" /\ leaseOwner[runnerTarget[r]] = r)
            => (walOpen[runnerTarget[r]] /\ nodeStatus[runnerTarget[r]] = "IN_FLIGHT")

\* Inv 3: Committed GraphStore version never exceeds actual cloud version.
NoPhantomCommits ==
    \A n \in Nodes : nodeVersion[n] <= cloudVersion[n]

\* Inv 4: IN_PROGRESS idempotency locks are always bounded by LeaseTTL (never 24h RetentionTTL).
IdemInProgressShortTTL ==
    (idemStatus = "IN_PROGRESS") => (idemExpiry <= clock + LeaseTTL)

Safety ==
    /\ TypeOK
    /\ FencingBounded
    /\ WalMatchesInFlight
    /\ NoPhantomCommits
    /\ IdemInProgressShortTTL

=============================================================================
