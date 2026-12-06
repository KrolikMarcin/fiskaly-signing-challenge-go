# 0004. Signature log and idempotent signing

- Status: Accepted
- Date: 2026-12-06

## Context

A signing request can commit and still fail to reach the client: the client times out while the signature is being computed, or the connection drops before the response arrives. The client cannot tell whether the device signed, so it retries, and the retry signs the same transaction again under the next counter. The chain stays valid, but one transaction now has two signatures. If only the last signature is stored, the first one is lost: nobody can see what it signed.

The server cannot recognise a retry by itself. Two identical requests may be one transaction sent twice or two transactions with the same data, such as two customers buying the same item. Only the client knows, so only a client-supplied identifier can tell them apart.

The specification defines `SignTransaction(deviceId, data)` and asks to store the counter and the last signature. It mentions neither retries nor a signature history. Its background, KassenSichV and RKSV, requires every signature to be kept.

## Decision drivers

- Every signature a device creates is stored, so none is lost.
- A retry of a committed request can return the original signature without advancing the counter.
- Concurrent retries, and a retry arriving while the original is still signing, produce exactly one signature.
- Legitimate transactions with identical data are both signed.
- `SignTransaction(deviceId, data)` keeps working unchanged: the identifier is optional.
- Same mapping to a relational database as ADR 0002.

## Options considered

### A. Signature log with an optional idempotency key per entry (chosen)

The repository keeps a log of every signature per device. The client may send an `Idempotency-Key` header holding a UUID; the key is stored with the log entry, and `uuid.Nil` stands for no key. One repository method does both:

```go
Sign(ctx context.Context, id, idempotencyKey uuid.UUID, requestFingerprint string,
    fn func(*Device) (Signature, error)) (Signature, error)
```

Under the per-device lock, it returns the signature stored under the key, or `ErrIdempotencyKeyReused` (`422`) if the key was stored with a different request fingerprint. Otherwise it runs `fn` on a copy and, on success, stores the device and appends the signature to the log, with the key if there is one, in the same step. In SQL: `SELECT … FOR UPDATE` on the device, look up `(device_id, idempotency_key)` in `signatures`, then `UPDATE` the device and `INSERT` the signature in one transaction, with `UNIQUE (device_id, idempotency_key)` as a backstop.

- Pro: there is no gap between checking the key and storing it, so concurrent retries cannot both sign. A retry that arrives while the original is signing waits on the lock and then finds the entry.
- Pro: a failed signing attempt stores nothing, so its retry signs normally.
- Pro: keys never expire, because the log they point into is kept. A retry is recognised however late it comes.
- Pro: one write method; a caller cannot sign without the signature being logged.
- Con: the repository knows that its write operation is signing.
- Con: in memory, the log grows with every signature.

### B. Idempotency records with a TTL, only the last signature stored

The key and the signature are kept in a separate per-device map and dropped after a TTL.

- Con: two concepts (records and their expiry) where the log needs one, plus a clock to inject for tests.
- Con: a retry after the TTL signs again, and signatures without a key are still lost.

### C. Signature log without idempotency keys

- Pro: simplest; nothing is lost.
- Con: a retry still signs twice. The log only makes the duplicate visible afterwards.

### D. Derive the key from the data (`hash(data_to_be_signed)`)

- Con: two different transactions with identical data are merged, and the second is never signed, without any error.

### E. Require the key

- Con: changes `SignTransaction(deviceId, data)`; a client written against the specification would get `400`.

### F. A separate idempotency store, such as Redis

- Con: it cannot commit together with the database that holds the device. If the process dies after the signature commits and before the key is stored, the retry signs again. Such a store can only be a cache in front of the database, never the source of truth.

### G. A generic `Update(fn func(*Device, SignatureLog) error)` with a log handle

- Pro: the idempotency rule would live in the service.
- Con: a caller could forget to look up the key or to append the signature, and the handle is valid only inside `fn`.

## Decision

Option A. Keys are scoped to the device and are UUIDs other than the nil UUID, compared in parsed form, so case does not matter. The request fingerprint is the hex-encoded SHA-256 of `data_to_be_signed`, computed by the service, so a reused key with different data is rejected and not treated as a replay. A replay returns the same `200` body as the original. Without the header, `Sign` still appends to the log.

## Consequences

- A client that retries with the same key gets exactly one signature per transaction. A client that sends no key, or a new key per attempt, can still get duplicates, but both are in the log.
- In memory, the log grows with every signature and is lost on restart, like the devices themselves. Each entry is bounded by the cap on `data_to_be_signed` (64 KiB by default). A relational repository keeps it in a `signatures` table, which is also the audit journal the regulations require.
- No endpoint reads the log yet; `GET /api/v0/devices/{id}/signatures` can be added without changing storage.
- `fn` still runs under the lock (ADR 0002); the key lookup and the append are negligible next to signing.
