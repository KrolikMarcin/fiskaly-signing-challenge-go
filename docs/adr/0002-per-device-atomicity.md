# 0002. Per-device atomicity via a repository callback

- Status: Accepted
- Date: 2026-12-06

## Context

Signing reads the device's counter and last signature, builds `<counter>_<data>_<last_signature_base64>`, signs it, stores the new signature and increments the counter. Many clients may sign with the same device at once. The counter must be strictly increasing and ideally gapless. Storage is in-memory now and may become a relational database, possibly behind several service instances.

So read, sign, store and increment must happen as one atomic step per device.

## Decision drivers

- No duplicate counters and no broken chain under concurrent load.
- No gaps: a failed signing attempt must not advance the counter.
- The mechanism must carry over to a relational database and to several instances.
- Callers must not be able to bypass it.
- Different devices should sign in parallel.
- A request that gives up, or whose deadline passes, must stop waiting for the device.
- Reads should not wait for signing.

## Options considered

### A. Repository callback (chosen)

```go
Sign(ctx context.Context, id, idempotencyKey uuid.UUID, requestFingerprint string,
    fn func(*Device) (Signature, error)) (Signature, error)
```

The repository gives `fn` exclusive access to one device and stores `fn`'s changes, and appends the signature `fn` returns to the device's signature log, only if `fn` succeeds. In memory: a lock per device that a waiting request can give up on; `fn` runs on a copy, which replaces the stored device on success; readers load a snapshot published on each commit. In SQL: `BEGIN; SELECT … FOR UPDATE; fn; UPDATE; INSERT INTO signatures; COMMIT`, or `ROLLBACK` on error. The idempotency key and the log are covered by ADR 0004.

```go
signature, err := s.repo.Sign(ctx, id, idempotencyKey, fingerprint,
    func(d *domain.Device) (domain.Signature, error) {
        return d.Sign(data)
    })
```

- Pro: the repository owns the transaction boundary and the domain owns the rule.
- Pro: the only write path for an existing device is locked, so it cannot be bypassed.
- Pro: commit-on-success means a failed signature leaves no trace, so there are no gaps.
- Pro: maps one-to-one to a row lock in SQL, which also holds across instances.
- Con: `fn` runs while the lock is held. It must be short and must not call the repository: the lock is not reentrant.

### B. `Get`, sign, then `Save`

- Pro: simplest code; a plain CRUD repository.
- Con: lost updates. Two requests read counter 5, both sign `5_…`, both save 6. This breaks the spec.

### C. Optimistic concurrency: sign, then compare-and-swap on the counter, retry on conflict

- Pro: no lock held while signing.
- Con: under contention on one device, most signatures are thrown away and recomputed, and signing is the expensive step.
- Con: needs retry limits and a decision on what to return when they run out.

### D. Keyed mutex in the service around `Get`/`Save`

- Pro: plain CRUD repository.
- Con: any caller that calls `Save` without the lock reintroduces the race.
- Con: works within one process only; with a database the lock is in the wrong place.

### E. One goroutine per device serving a request channel (actor)

- Pro: no explicit locks; a waiting request can honour `ctx` through `select`.
- Con: single-process only, like D. Scaling out would need each device routed to exactly one instance.
- Con: goroutine lifecycle to manage: start, stop on shutdown, idle eviction.
- Con: reads either go through the actor or need a snapshot anyway.
- Neutral: no faster. With 8 goroutines on one device on an 8-core machine, an ECDSA P-384 signature took 181 µs with a mutex and 178 µs with an actor; signing dominates both.

### In-memory lock variants for option A

Each variant keeps the same `Sign` contract and the same guarantees. They differ only in who waits, and for how long.

- **`sync.Mutex` per device.** Writers and readers take the same lock. A request cancelled while waiting still waits its turn, then returns `ctx.Err()` without signing. Reads queue behind every signer already waiting on that device: once a waiter has waited over 1 ms, Go's mutex hands the lock over in arrival order. With 32 signers on one device, a `Get` waited about 70 ms. `Get` and `List` cannot be cancelled while they wait.
- **One-slot semaphore (chosen for writers)** (a `chan struct{}` with capacity 1, or `x/sync/semaphore`). Acquiring it in a `select` with `ctx.Done()` lets a cancelled request stop waiting at once. If readers acquire it too, no other synchronization is needed. Waiters are served in arrival order. Cost: a few more lines than a mutex, and readers that take it can fail with `ctx.Err()` under load.
- **Lock-free reads with an `atomic.Pointer` snapshot (chosen for readers).** Writers still serialize, but each commit publishes a new `DeviceInfo` through an atomic pointer, and readers load it without taking the lock, so reads never wait for signing and never fail because of it. This is the read behaviour of a relational database: a plain `SELECT` is not blocked by another transaction's `SELECT … FOR UPDATE` and returns the last committed row. This is the only variant that needs `atomic`: readers skip the lock, so the pointer swap must be atomic to be race-free. Cost: a second mechanism next to the lock, one small allocation per signature, every write path must publish, and published snapshots must never be modified.
- **`sync.RWMutex` per device.** This doesn't help. The write lock must cover the whole signing step, so readers block during signing just as with a mutex, and Go's `RWMutex` also holds new readers back while a writer is waiting.

The variants only change waiting; none of them changes correctness. Signing takes about a millisecond, but on a busy device the queue grows, and with a mutex every request in it, including those whose client is gone or whose deadline has passed, holds a goroutine until its turn. Only the semaphore lets a request leave the queue, so a request deadline bounds how long anything waits. Readers have no reason to be in the queue at all.

## Decision

Option A, with a one-slot semaphore per device for writers and an atomic snapshot for readers. The in-memory repository has a read-write mutex that guards only the device map (lookups and `List` share it; `Create` takes it exclusively), and an entry `{lock chan struct{}; info atomic.Pointer[DeviceInfo]; device Device; signatures …}` per device. `Sign` releases the map lock before taking the device lock, which it waits for in a `select` with `ctx.Done()`, runs `fn` on a copy and, on success, stores the copy, publishes a new `DeviceInfo` snapshot and appends the signature to the log. `Create` publishes the first snapshot. `Get` and `List` load the snapshot without the device lock and return `DeviceInfo`, so a reader never waits for signing, never sees a half-applied update and never gets a device that can sign.

## Consequences

- Signing with one device is serialized. The spec makes this unavoidable, because each signature depends on the previous one.
- A request whose context ends while it waits for a device returns `ctx.Err()` at once; the API turns that into `503`. With the API's per-request timeout, no request waits for a device longer than that timeout.
- Reads return the state as of the last committed signature: a `Get` during a signature in progress shows the counter before it. Read latency does not depend on signing load.
- Every write to a stored device must publish a new snapshot, or reads go stale. `Create` and `Sign` are the only write paths and both publish. Each signature costs one small allocation for its snapshot.
- The copy `fn` works on shares only the signer with the stored device, and the signer is used only under the device lock; byte data is held in strings. A failed `fn` therefore leaves the stored device untouched.
- Devices are never deleted, so an entry found by `Sign` cannot disappear while it waits for the lock.
- A request that is cancelled or times out while its signature is being computed still commits it. A client that retries with an idempotency key gets the committed signature back instead of a second one (ADR 0004).
- Tests sign hundreds of times in parallel under `-race` and check that the counters are exactly 0..N-1 and the chain is intact; removing the device lock makes them fail. Other tests check that a cancelled waiter returns without running `fn` and that reads return while a signature is in progress.
