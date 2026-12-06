# 0003. Algorithm extensibility via a key factory registry

- Status: Accepted
- Date: 2026-12-06

## Context

The system supports RSA and ECDSA. The spec asks for a signing design that can be extended to other algorithms without changing the core domain logic. Creating a device generates a key pair for the chosen algorithm, signing uses it, and the API exposes the public key.

## Decision drivers

- Adding an algorithm must not change `domain` or `service`.
- The domain should depend on a behaviour (sign), not on key types.
- No hidden global state, so tests can inject their own factories.

## Options considered

### A. Injected registry `map[Algorithm]KeyFactory` (chosen)

```go
type KeyFactory func() (signer domain.Signer, publicKeyPEM []byte, err error)

func Factory[S domain.Signer](generate func() (S, []byte, error)) KeyFactory
```

`main.go` builds the registry, `"RSA": service.Factory(crypto.RSAKeyFactory{Bits: 2048}.Generate)`, and passes it to `service.New`. The service looks up the factory for the requested algorithm; an unknown name gives `ErrUnsupportedAlgorithm`. A `Device` holds only a `domain.Signer` and the public key PEM.

- Pro: a new algorithm is a signer and factory in `crypto/`, a case in `crypto.Verify`, and one registry entry in `main.go`.
- Pro: the mapping from `"RSA"` and `"ECC"` to code exists in one place.
- Pro: tests inject factories with fast keys (`crypto.RSAKeyFactory{Bits: 1024}`) or plain functions that return stub signers.
- Pro: `service` declares the factory type it uses and imports only `domain`; `crypto` imports no project package and declares no interface.
- Con: a function type, a small generic adapter and a map to explain.

### B. `switch` on the algorithm in the service

- Pro: the most direct code.
- Con: every new algorithm edits the service, which the spec asks to avoid.

### C. Global registry filled in `init()`

- Pro: no wiring.
- Con: hidden global state, order-dependent initialization, hard to override in tests.

## Decision

Option A. The factories reuse the provided key generators. RSA uses 2048-bit keys by default, with PKCS#1 v1.5 and SHA-256; ECDSA uses P-384 with SHA-384 and ASN.1 signatures. Public keys are exposed as standard PKIX `PUBLIC KEY` PEM blocks, which tools such as openssl accept.

## Consequences

- The set of supported algorithms is configuration in `main.go`, not domain code.
- The crypto factories return their concrete signer types. Go has no covariant return types, so `func() (RSASigner, []byte, error)` is not a `KeyFactory`; `service.Factory` converts it in one place, where the registry is built, instead of `crypto` declaring a copy of `domain.Signer` for the factories to return.
- `Signer.Sign` and `KeyFactory` take no `context.Context`; a remote signer (HSM, KMS) would need one added so a slow call can be cancelled.
- A persistent repository will also need to rebuild a signer from stored key bytes. The provided PEM marshalers are kept for that, unused for now.
