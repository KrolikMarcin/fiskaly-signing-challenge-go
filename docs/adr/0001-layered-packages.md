# 0001. Layered packages

- Status: Accepted
- Date: 2026-12-06

## Context

The challenge asks for storage that is in-memory now but replaceable by a relational database later, and for signing that can be extended to new algorithms without changing the core domain logic. The scaffold provides `api/`, `crypto/`, and empty `domain/` and `persistence/` packages.

## Decision drivers

- Storage must be swappable without touching business rules.
- The signing rule (signed-data format, chaining, counter) must be testable without HTTP or storage.
- The structure must be easy to explain.

## Options considered

### A. Four layers, with the repository interface in `domain` (chosen)

```
api ──▶ service ──▶ domain ◀── persistence

crypto: imported only by main.go
```

- `api`: HTTP only.
- `service`: the use cases (create, get, list, sign); picks the key factory and calls the repository.
- `domain`: `Device` and its `Sign` rule, `DeviceInfo`, the `Signer` and `DeviceRepository` interfaces, sentinel errors. It imports no project package.
- `persistence`: the in-memory repository.
- `crypto`: signers and key factories. Its signers satisfy `domain.Signer` without importing `domain`; `main.go` wires its factories into the service through `service.Factory`.

Pros and cons:

- Pro: dependencies point inward. The consumer owns each interface, so a SQL repository is a new package implementing an existing contract.
- Pro: each layer can be tested on its own.
- Con: one more package than a service this small strictly needs.

### B. Flat: domain and service merged

- Pro: fewer packages.
- Con: orchestration (factory lookup, repository calls) mixes with the pure signing rule.

### C. `internal/` hexagonal layout

- Pro: explicit ports-and-adapters vocabulary.
- Con: more directories and ceremony than the problem needs, and it moves the scaffold's packages around.

## Decision

Option A.

## Consequences

- `persistence` imports `domain`, never the reverse.
- `main.go` is the composition root: it builds the key factory registry, the repository, the service and the server.
- The repository's `Get` and `List` return `domain.DeviceInfo`, which has no signer, so only code running inside `DeviceRepository.Sign` can sign with a stored device. The compiler enforces this.
