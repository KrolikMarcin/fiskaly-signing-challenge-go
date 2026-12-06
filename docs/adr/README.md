# Architecture Decision Records

The decisions that shape the design, each with the alternatives considered ([MADR](https://adr.github.io/madr/) format).

| # | Title | Summary |
|---|---|---|
| [0001](0001-layered-packages.md) | Layered packages | `api` → `service` → `domain` ← `persistence`; `domain` owns the repository and signer interfaces |
| [0002](0002-per-device-atomicity.md) | Per-device atomicity via a repository callback | `repo.Sign(ctx, id, …, fn)` runs the signing step under a per-device lock, on a copy, stored only on success; reads load an atomic snapshot |
| [0003](0003-algorithm-extensibility.md) | Algorithm extensibility via a key factory registry | An injected `map[Algorithm]KeyFactory`; a new algorithm touches no domain or service code |
| [0004](0004-idempotent-signing.md) | Signature log and idempotent signing | Every signature is appended to a per-device log; an optional `Idempotency-Key` stored with the entry makes a retry return the original signature |
