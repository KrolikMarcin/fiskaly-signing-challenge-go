# CLAUDE.md

fiskaly interview challenge: an HTTP service that manages **signature devices** and signs transaction data with them. Full spec is in `README.md`; read it before changing domain behaviour. The reviewers care about code quality more than feature count, and the author must be able to explain every design choice in the interview.

## Commands

```bash
go run .                 # serves on :8080 (health: GET /api/v0/health)
go build ./...
go test -race ./...      # always use -race: concurrency is a core requirement
go vet ./...
golangci-lint run ./...  # v2, config in .golangci.yml; must report 0 issues
golangci-lint run --fix ./... && golangci-lint fmt ./...   # auto-fix (wsl_v5 blank lines, gofumpt, goimports)
```

CI (`.github/workflows/ci.yml`) runs build, vet and `go test -race` on the Go version in `go.mod`, and golangci-lint pinned to the local version (v2.15.0); keep the pin in step when upgrading the linter.

Go 1.22+ (needed for `ServeMux` method and `{id}` patterns), module `github.com/fiskaly/coding-challenges/signing-service-challenge`. Dependencies: `github.com/google/uuid` and, for tests, `github.com/stretchr/testify` (`require` for preconditions, `assert` for checks). No router library.

## Design decisions

Only the decisions that shape the design get an ADR in `docs/adr/` (MADR format, indexed in `docs/adr/README.md`): layers (0001), per-device atomicity (0002), algorithm extensibility (0003) and the signature log with idempotent signing (0004). Keep them in step with the code; don't add ADRs for routine choices.

Comments say what the code does. No ADR references and no rationale essays; a one-line reason only where the code would otherwise look wrong. Prefer the simplest design that meets the spec: interview reviewers will ask about every mechanism.

## Layout

Dependencies: `api` → `service` → `domain` ← `persistence`; `crypto` is a leaf, imported only by `main.go` (and tests). `domain` imports no project package: it declares the `Signer` it needs, and crypto's concrete signers satisfy it structurally. `crypto` declares no interface; `service.Factory` adapts its factories where `main.go` builds the registry.

| Package | Purpose |
|---|---|
| `main.go` | Composition root: key factory registry, repository, service, server; settings come from `defaultConfig()` in `config.go` (`api.Config`, `service.Config`, RSA key size, log level); graceful shutdown (a second signal exits at once) |
| `api/` | `server.go`: `Server`, `NewServer`, `DeviceService`, `Run` and `Serve` (`Serve(ctx, listener)` logs the bound address and holds the shutdown logic, closing connections still active after `ShutdownTimeout`; `Run` only listens; `NewServer` takes `slog.Default()` for a nil logger); `routes.go`: the route table in `Handler` and the `withRequestTimeout` middleware that gives every request a deadline; `device.go` and `health.go`: handlers and their request/response types; handlers parse the device ID and `Idempotency-Key` into `uuid.UUID` before reading the body and calling the service; `json.go`: strict JSON decoding and compact response helpers (`{"data": …}` / `{"errors": […]}`); `errors.go`: error → status mapping in `writeError`; `config.go`: `Config` (listen address, HTTP, request and shutdown timeouts, request body cap; `DefaultConfig()` holds the values; `NewServer` fills zero or negative fields from it; `export_test.go` exposes `withDefaults` to tests); handlers and helpers are unexported, only `NewServer`, `Handler`, `Run`, `Serve`, `Config` and `DeviceService` are public |
| `service/` | Use cases (`service.Devices`, built with `service.New(repo, keyFactories, service.Config)`); `Config` in `config.go` (`MaxDataBytes`, `MaxConcurrentKeyGenerations`; unset fields take `DefaultConfig()`; `export_test.go` exposes `withDefaults` to tests); read use cases pass on the `domain.DeviceInfo` the repository returns; `CreateDevice` returns the stored device for a retry with the same algorithm and label (checked before key generation and again if `Create` loses a race), `ErrDeviceExists` otherwise, and generates keys only in a free slot of a channel semaphore, waiting with `ctx`; once a key is generated, it stores the device with `context.WithoutCancel`, so a request that ends during key generation does not waste the key; `SignTransaction` rejects data over `MaxDataBytes`, passes the optional idempotency key and, with it, the hex-encoded SHA-256 of the data as request fingerprint; `KeyFactory` function type returning a `domain.Signer`, the generic `Factory` adapter for generators that return a concrete signer, and the injected `map[domain.Algorithm]KeyFactory` |
| `domain/` | `Device` (unexported fields; read through `ID()` and `Info()`, changed only by `Sign`, the chaining rule), the `Signer` interface, `DeviceInfo`, device IDs and idempotency keys as `uuid.UUID`, parsed from client strings by `ParseDeviceID` and `ParseIdempotencyKey` (called in `api`; hyphenated 36-character form only, any case; the base case uses the lowercase form), input validation (`ValidateDeviceID`, `ValidateLabel`, `ValidateDataToBeSigned`), sentinel errors, `DeviceRepository` interface |
| `persistence/` | In-memory repository: a `sync.RWMutex` over the device map (read-locked by lookups and `List`, write-locked only by `Create`); per device a one-slot channel lock for writers (`acquire(ctx)` waits in a `select` with `ctx.Done()`, `release`), an `atomic.Pointer[domain.DeviceInfo]` snapshot for readers (`publish` in `Create` and on each commit; never modified once stored), the device, its signature log (index = counter) and an idempotency-key index into the log; `Create` returns `ctx.Err()` without storing if the request is already cancelled; `Sign(ctx, id, idempotencyKey, requestFingerprint, fn)` locks the device, stops waiting and returns `ctx.Err()` without running `fn` if the request is cancelled or times out while waiting, returns the logged signature for a known key (`ErrIdempotencyKeyReused` if the fingerprint differs), otherwise runs `fn` on a copy and, only on success, stores it, publishes a new snapshot and appends the signature; `Get`/`List` load the snapshot without the device lock, so they never wait for signing and return the last committed state; `export_test.go` exposes the log to tests |
| `crypto/` | Concrete `RSASigner` and `ECDSASigner` and the factories that return them; RSA (2048-bit by default, at least 1024, PKCS#1 v1.5, SHA-256) and ECDSA (P-384, SHA-384, ASN.1) signers, key factories, PKIX PEM, `Verify` |

The provided PEM marshalers are unused (kept for a future persistent repository). Their quirks remain: inconsistent method names and receivers, and an unchecked `pem.Decode` result.

## Domain rules (from the spec)

- Device: `id` (UUID, provided by the client), `algorithm` (`ECC` | `RSA`), optional `label`, `signature_counter` (internal only, starts at 0), key pair generated on creation, plus the last signature.
- Signing: `secured_data_to_be_signed = "<signature_counter>_<data_to_be_signed>_<last_signature_base64>"`. When the counter is 0, use `base64(device.id)` in place of the last signature.
- Response: `{"signature": <base64>, "signed_data": <secured string>}`. Then `signature_counter += 1`.
- Operations: CreateSignatureDevice, SignTransaction, plus list and get for devices, exposed as REST under `/api/v0/...`.

## Constraints to respect

- **Concurrency:** many clients sign with the same device at once. The counter must increase strictly, with no gaps, and read counter, sign, store the last signature and increment must happen as one atomic step per device. Any change to a stored device goes through `DeviceRepository.Sign`, which also appends the signature to the log; never `Get` then write back. The callback must call `Device.Sign` exactly once and must not call the repository (it would wait for itself). Every write to a stored device must publish a new snapshot, or reads go stale. The repository's `Get` and `List` return `domain.DeviceInfo`, so only the `Sign` callback ever holds a `Device` that can sign; keep it that way. `Device` holds byte data as strings so copies share no mutable state. Tests build devices with `NewDevice` and advance them with `Sign`; give stub signers a fixed-size output, since each signed payload embeds the previous signature.
- **Extensibility:** adding a new algorithm must not touch core domain logic: add a signer and key factory in `crypto/`, a case in `crypto.Verify`, and one registry entry in `main.go`, wrapped in `service.Factory` (ADR 0003).
- **Storage:** in-memory for now, behind `domain.DeviceRepository` so it can be swapped for a relational DB later (`Sign` maps to `SELECT … FOR UPDATE`, `UPDATE` and `INSERT INTO signatures` in one transaction). Don't leak storage details into the domain.
- **Verifiable correctness:** tests must prove adherence to the spec: the signed-data format, the base case, counter monotonicity under concurrent load, and signatures that verify against the device's public key. Tests use `crypto.RSAKeyFactory{Bits: 1024}` to keep key generation fast.
- **Client errors:** 4xx messages name no Go types and echo no client values.

## Deliverable notes

- The README must state which AI tools were used and for which parts of the challenge. Keep that section current and generic: name the tool and the parts of the challenge it was used for, not individual review rounds or fixes.
- Work happens on `feat/signing-service`, one commit per layer or per concern, each passing `go test -race ./...`.
