# Signature Service - Coding Challenge

## Solution

### Running and testing

Requires Go 1.22 or newer.

```bash
go run .                 # serves on :8080
go test -race ./...      # full test suite under the race detector
golangci-lint run ./...  # linters, configured in .golangci.yml
```

GitHub Actions (`.github/workflows/ci.yml`) builds, vets and runs the tests under the race detector on Go 1.22, and runs golangci-lint, on every push to `main` and every pull request.

Example session:

```bash
ID=$(uuidgen | tr A-Z a-z)

curl -s -X POST localhost:8080/api/v0/devices \
  -d "{\"id\": \"$ID\", \"algorithm\": \"ECC\", \"label\": \"till 1\"}"

curl -s -X POST localhost:8080/api/v0/devices/$ID/signatures \
  -d '{"data_to_be_signed": "hello"}'

# With an idempotency key, resending the request returns the same signature.
KEY=$(uuidgen)
curl -s -X POST localhost:8080/api/v0/devices/$ID/signatures \
  -H "Idempotency-Key: $KEY" -d '{"data_to_be_signed": "coffee"}'

curl -s localhost:8080/api/v0/devices/$ID
curl -s localhost:8080/api/v0/devices
```

### API

| Method and path | Body | Success | Errors |
|---|---|---|---|
| `POST /api/v0/devices` | `{"id", "algorithm": "RSA" \| "ECC", "label"?}` (`id` a UUID other than the nil UUID, in the hyphenated 36-character form, label at most 256 bytes) | `201` + device, `Location` header | `400`, `409`, `413`, `503` |
| `GET /api/v0/devices` | | `200` + devices ordered by ID | |
| `GET /api/v0/devices/{id}` | | `200` + device | `400`, `404` |
| `POST /api/v0/devices/{id}/signatures` | `{"data_to_be_signed"}` (at most 64 KiB), optional `Idempotency-Key` header | `200` + `{"signature", "signed_data"}` | `400`, `404`, `413`, `422`, `503` |

A device is returned as `{"id", "algorithm", "label", "signature_counter", "public_key"}`, where `public_key` is a PKIX PEM block that can be used to verify signatures. Responses are wrapped in `{"data": …}`; errors in `{"errors": […]}`. Device IDs and idempotency keys are accepted in any case and returned in lowercase; the first signature of a device chains to `base64` of that lowercase form, the `id` the API returns. A request that is cancelled, or runs past the 5 s request timeout, gets `503`, also while it waits for a busy device or for a key generation slot; unexpected errors get `500` with a generic message.

**Retries.** Creating a device again with the same `id`, `algorithm` and `label` returns the stored device with `201`, so a create whose response was lost can be retried; a different algorithm or label gets `409`. A create whose request ends while its key is being generated still stores the device, so the retry does not generate a second key. A signing request may carry an `Idempotency-Key` header (a UUID, scoped to the device). A request that repeats a key gets the signature stored for it and does not advance the counter; repeating a key with different data gets `422`. Use one key per transaction and resend it on every retry.

### Design overview

```
api ──▶ service ──▶ domain ◀── persistence

crypto: imported only by main.go; its signers satisfy domain.Signer
```

- **`domain`**: the `Device` model and its signing rule (`Device.Sign`), sentinel errors, and the `DeviceRepository` interface.
- **`service`**: the use cases. Key generation goes through a registry of key factories (`func() (domain.Signer, []byte, error)`) keyed by algorithm, injected in `main.go`, so a new algorithm needs no domain or service change.
- **`persistence`**: the in-memory repository, which keeps each device and the log of all its signatures.
- **`crypto`**: RSA (2048-bit, PKCS#1 v1.5, SHA-256) and ECDSA (P-384, SHA-384) signers and key factories.
- **`api`**: HTTP handlers, strict request decoding, and the mapping from errors to status codes.

**Concurrency.** Reading the counter, signing, storing the signature and incrementing the counter happen as one atomic step per device: the service passes the signing step as a callback to `DeviceRepository.Sign`, which runs it under that device's lock, on a copy, and stores the copy and appends the signature to the device's log only if signing succeeds. The counter therefore never repeats and never skips, and different devices sign in parallel. A request cancelled or timed out while waiting for a busy device stops waiting at once and does not sign. Reads do not take the device lock: each commit publishes a snapshot of the device, and `Get` and `List` return the last committed state without waiting for signing, as a plain `SELECT` would in a database. A relational repository would implement the same contract with `SELECT … FOR UPDATE` in a transaction.

**Signature log and idempotency.** Every signature is kept, as the KassenSichV and RKSV background requires, so a signature whose response was lost is not lost with it. An idempotency key is stored with its log entry: `DeviceRepository.Sign` looks it up and stores it under the same device lock and in the same step as the signature, and keys never expire. Concurrent retries, and a retry that arrives while the original is still signing, therefore get one signature between them. The key comes from the client because the server cannot tell a retry from a second transaction with the same data.

**Correctness.** The tests prove the specification directly: the signed-data format, the base case (`base64(id)`), chaining, a gapless counter under concurrent signing per algorithm (200 calls through the service, 100 HTTP requests through the full stack), and signatures that verify against the public key the API returns. Removing the per-device serialization makes the concurrency tests fail.

The four decisions that shape the design (layers, per-device atomicity, algorithm extensibility, the signature log with idempotent signing) are recorded with their alternatives in [`docs/adr/`](docs/adr/README.md).

### Changes to the provided code

- **Response helpers** are unexported, now marshal before writing the status code, set `Content-Type: application/json`, and stop after a marshaling failure instead of writing a second response.
- **Routing** uses Go 1.22 `ServeMux` patterns (`go.mod` raised from 1.20 to 1.22). The manual method check in `Health` became redundant: the mux answers other methods with `405`.
- **`main.go`** wires the dependencies, logs with `log/slog`, and shuts the server down gracefully on SIGINT/SIGTERM, using an `http.Server` with timeouts. Settings live in `config.go`: `defaultConfig()` holds the server settings (`api.Config`: listen address, timeouts including the per-request timeout, request body cap), the service limits (`service.Config`: maximum size of the data to be signed, number of key pairs generated at once), the RSA key size and the log level. Logs are JSON on stdout. A second signal during shutdown stops the process at once.
- **Public keys** are exposed as standard PKIX `PUBLIC KEY` PEM blocks rather than through the provided marshalers, whose PEM types (`RSA_PUBLIC_KEY`, `PUBLIC_KEY`) are not recognized by standard tools.
- **Key generation** was changed from the provided 512-bit RSA keys, which are factorable, to 2048-bit keys.
- The provided marshalers are unused for now; they are what a persistent repository would use to store private keys.

### Limitations and future work

- **Reading the signature log.** Every signature is stored, but no endpoint returns them yet. `GET /api/v0/devices/{id}/signatures` can be added without changing storage; signing requests could then answer with `201 Created` plus a `Location` header.
- **Relational storage.** A SQL repository would implement `Sign` with `SELECT … FOR UPDATE`, an `UPDATE` of the device and an `INSERT` into a `signatures` table in one transaction, which also keeps the guarantees across several service instances. It would store private keys encrypted or in an HSM, and rebuild signers through a loader declared in `domain` and injected by `main.go`, so `persistence` still imports only `domain`.
- **Duplicate signatures on retry without a key.** A request cancelled while its signature is being computed still commits it, so a client that retries without an idempotency key can get the same data signed twice. Both signatures are in the log.
- **Memory.** The in-memory repository has no cap: devices and each device's signature log (signature, signed data with the client's data, idempotency-key entry) grow without bound and are lost on restart. The data to be signed is capped (64 KiB by default), which bounds the size of each log entry but not their number. A cap would belong to the in-memory repository only (a database has its own storage limits): a maximum number of devices and a total number of signatures, passed to `NewInMemoryDeviceRepository`. When full, it would reject new creates and signs with a storage-full error (`507 Insufficient Storage`) and never evict, since the log is the audit trail. Counting entries is used rather than bytes, since Go cannot cheaply measure map memory, and a total rather than a per-device limit, so no single device has a lifetime signing quota.
- **Configuration.** The settings in `config.go` (server settings, service limits, RSA key size, log level) are fixed in `defaultConfig()`; nothing is read from flags or the environment yet. A missing environment variable would arrive as zero, so `api.Config` and `service.Config` both fill zero or negative fields with their defaults. RSA keys below 1024 bits are rejected. The label limit, curves, hashes and signed-data format are domain or spec rules, not configuration.
- **Abuse protection.** There is no authentication, quota or rate limiting. Key generation, which costs noticeable CPU for RSA, runs at most once per CPU at a time by default; further creates wait for a slot until their request times out.
- **RSA-PSS.** With 2048-bit keys, RSA-PSS with a hash-length salt fits; PKCS#1 v1.5 is kept for now.
- **Pagination.** `GET /api/v0/devices` returns all devices, so its memory grows with their number, and it holds the device map's read lock while it copies them, which delays a waiting create and the lookups queued behind it. A keyset page (`?limit=&after=<id>`) would bound both.
- **Packaging.** There is no container image: the service needs only Go to run, and with in-memory storage a container would lose its data on every restart. Once the repository moves to Postgres, a multi-stage Dockerfile (distroless base, non-root user) and a `docker-compose.yml` running the service with the database would be added.

### AI tools used

- **Claude Code (Claude Opus 5.5)** was used for:
  - **Design:** discussing each decision and its alternatives before writing code, and drafting the ADRs in `docs/adr/`.
  - **Implementation:** writing the code and tests in each layer, and the CI workflow.
  - **Review:** reviewing the code for correctness, concurrency and clarity, and fixing what the reviews found.
  - **Documentation:** writing this README and the code comments.

## Instructions

This challenge is part of the software engineering interview process at fiskaly.

If you see this challenge, you've passed the first round of interviews and are now at the second and last stage.

We would like you to attempt the challenge below. You will then be able to discuss your solution in the skill-fit interview with two of our colleagues from the development department.

The quality of your code is more important to us than the quantity.

### Project Setup

For the challenge, we provide you with:

- Go project containing the setup
- Basic API structure and functionality
- Encoding / decoding of different key types (only needed to serialize keys to a persistent storage)
- Key generation algorithms (ECC, RSA)
- Library to generate UUIDs, included in `go.mod`

You can use these things as a foundation, but you're also free to modify them as you see fit.

### Prerequisites & Tooling

- Golang (v1.20+)

### The Challenge

The goal is to implement an API service that allows customers to create `signature devices` with which they can sign arbitrary transaction data.

#### Domain Description

The `signature service` can manage multiple `signature devices`. Such a device is identified by a unique identifier (e.g. UUID). For now you can pretend there is only one user / organization using the system (e.g. a dedicated node for them), therefore you do not need to think about user management at all.

When creating the `signature device`, the client of the API has to choose the signature algorithm that the device will be using to sign transaction data. During the creation process, a new key pair (`public key` & `private key`) has to be generated and assigned to the device.

The `signature device` should also have a `label` that can be used to display it in the UI and a `signature_counter` that tracks how many signatures have been created with this device. The `label` is provided by the user. The `signature_counter` shall only be modified internally.

##### Signature Creation

For the signature creation, the client will have to provide `data_to_be_signed` through the API. In order to increase the security of the system, we will extend this raw data with the current `signature_counter` and the `last_signature`.

The resulting string (`secured_data_to_be_signed`) should follow this format: `<signature_counter>_<data_to_be_signed>_<last_signature_base64_encoded>`

In the base case there is no `last_signature` (= `signature_counter == 0`). Use the `base64`-encoded device ID (`last_signature = base64(device.id)`) instead of the `last_signature`.

This special string will be signed (`Signer.sign(secured_data_to_be_signed)`) and the resulting signature (`base64` encoded) will be returned to the client. The signature response could look like this:

```json
{ 
    "signature": <signature_base64_encoded>,
    "signed_data": "<signature_counter>_<data_to_be_signed>_<last_signature_base64_encoded>"
}
```

After the signature has been created, the signature counter's value has to be incremented (`signature_counter += 1`).

#### API

For now we need to provide two main operations to our customers:

- `CreateSignatureDevice(id: string, algorithm: 'ECC' | 'RSA', [optional]: label: string): CreateSignatureDeviceResponse`
- `SignTransaction(deviceId: string, data: string): SignatureResponse`

Think of how to expose these operations through a RESTful HTTP-based API.

In addition, `list / retrieval operations` for the devices generated in the `CreateSignatureDevice` operation should be made available to the customers.

#### QA / Testing

As we are in the business of compliance technology, we need to make sure that our implementation is verifiably correct. Think of an automatable way to assure the correctness (in this challenge: adherence to the specifications) of the system.

#### Technical Constraints & Considerations

- The system will be used by many concurrent clients accessing the same resources.
- The `signature_counter` has to be strictly monotonically increasing and ideally without any gaps.
- The system currently only supports `RSA` and `ECDSA` as signature algorithms. Try to design the signing mechanism in a way that allows easy extension to other algorithms without changing the core domain logic.
- For now it is enough to store signature devices in memory. Efficiency is not a priority for this. In the future we might want to scale out. As you design your storage logic, keep in mind that we may later want to switch to a relational database.

### AI Tools

The use of AI tools to aid completing the challenge is permitted, but you will need to be able to reason about the design and implementation choices made when you reach the interview stage. Furthermore, if you used any AI tools, you need to clearly state which tools were used for different parts of the challenge. Ensure that you document this inside the `README` for your repository, so that it is visible to the reviewers.

### Credits

This challenge is heavily influenced by the regulations for `KassenSichV` (Germany) as well as the `RKSV` (Austria) and our solutions for them.
