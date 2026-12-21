# WAL, Subgraph Lease & Idempotency Statecharts

Operator-facing statecharts matching [`spec/SubstateWalLease.tla`](SubstateWalLease.tla), enforced at runtime by `src/engine/executor.zig`, `src/engine/reconciler.zig`, `src/engine/observer.zig`, and property-tested against both SQLite and PostgreSQL in `src/tests/prop_wal_lease.zig`.

## 1. Resource Node Lifecycle (`nodes.status`)

```mermaid
stateDiagram-v2
    [*] --> CLEAN : import-tfstate / initial commit

    CLEAN --> IN_FLIGHT : beginApplyIntent (fenced lease + open WAL)
    CLEAN --> DRIFTED : observer sweep / EventBridge CloudTrail
    DRIFTED --> IN_FLIGHT : executor apply or Mode 1 reconciler (fenced lease)
    DRIFTED --> CLEAN : observer/reconciler confirms live == desired

    IN_FLIGHT --> CLEAN : commitApplyIntent (fencing_token matches)
    IN_FLIGHT --> RECONCILE_NEEDED : partial provider error (atomic reconcileNodeState)
    IN_FLIGHT --> CLEAN : startup reconcileInFlight after lease expiry (resource.read adopts cloud state)

    RECONCILE_NEEDED --> IN_FLIGHT : next apply acquires lease & begins WAL
    RECONCILE_NEEDED --> CLEAN : startup reconcileInFlight after lease expiry
```

**Key Safety Invariants:**
1. **Atomic Partial-Failure Path**: A partial provider error during `executor` apply or Mode 1 `reconciler` healing transitions `IN_FLIGHT -> RECONCILE_NEEDED` atomically via `reconcileNodeState` (never via `CLEAN`).
2. **Zombie Writer Fencing**: Any commit with a stale `fencing_token` is rejected (`error.FencingTokenMismatch`), leaving the newer owner's committed state untouched.
3. **Observer Isolation**: `updateObservedState` and `markNodeStatus` never clobber an `IN_FLIGHT` node.

## 2. Stripe-Style Idempotency Key Lifecycle (`idempotency_keys.status`)

```mermaid
stateDiagram-v2
    [*] --> IN_PROGRESS : beginIdempotencyKey (short TTL = lease_ttl_sec, heartbeated)

    IN_PROGRESS --> COMPLETED : completeIdempotencyKey (expands TTL = retention_ttl_sec)
    IN_PROGRESS --> FAILED : clean error exit (immediate retry allowed)
    IN_PROGRESS --> IN_PROGRESS : SIGKILL/OOM -> expires in lease_ttl_sec -> retry re-acquires

    COMPLETED --> COMPLETED : matching fingerprint -> 0-RPC cached replay
    COMPLETED --> [*] : retention_ttl_sec elapsed (new run may reuse key)
```
