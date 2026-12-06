// Package persistence provides an in-memory, concurrency-safe device
// repository.
package persistence

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// InMemoryDeviceRepository stores devices and their signatures in memory.
// Signing with one device runs one request at a time; different devices sign
// in parallel. Reads do not wait for signing: they return the device as of
// its last committed signature. Create it with NewInMemoryDeviceRepository;
// the zero value is not usable.
type InMemoryDeviceRepository struct {
	mu      sync.RWMutex // guards the map, not the devices in it; only Create writes it
	devices map[uuid.UUID]*deviceEntry
}

// deviceEntry holds one device, its signature log, and the lock that guards
// them, plus a snapshot of the device for readers.
type deviceEntry struct {
	lock             chan struct{}                     // capacity 1; full while the entry is locked
	info             atomic.Pointer[domain.DeviceInfo] // never modified once stored
	device           domain.Device
	signatures       []storedSignature // index is the signature counter
	byIdempotencyKey map[uuid.UUID]keyedSignature
}

// storedSignature is one entry of a device's signature log. Byte data is held
// in strings, so callers cannot change the log through what they are given.
type storedSignature struct {
	signature  string
	signedData string
}

// keyedSignature points from an idempotency key to its signature.
type keyedSignature struct {
	counter            int
	requestFingerprint string
}

// The assignment fails to compile if InMemoryDeviceRepository stops
// implementing domain.DeviceRepository.
var _ domain.DeviceRepository = (*InMemoryDeviceRepository)(nil)

// NewInMemoryDeviceRepository creates an empty repository.
func NewInMemoryDeviceRepository() *InMemoryDeviceRepository {
	return &InMemoryDeviceRepository{devices: make(map[uuid.UUID]*deviceEntry)}
}

// Create stores a new device, or returns domain.ErrDeviceExists. If ctx is
// already done, it returns ctx.Err() without storing the device.
func (r *InMemoryDeviceRepository) Create(ctx context.Context, device domain.Device) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.devices[device.ID()]; exists {
		return domain.ErrDeviceExists
	}

	entry := &deviceEntry{
		lock:             make(chan struct{}, 1),
		device:           device,
		byIdempotencyKey: make(map[uuid.UUID]keyedSignature),
	}
	entry.publish()
	r.devices[device.ID()] = entry

	return nil
}

// Get returns a read-only view of the device as of its last committed
// signature, or domain.ErrDeviceNotFound. It does not wait for signing.
func (r *InMemoryDeviceRepository) Get(_ context.Context, id uuid.UUID) (domain.DeviceInfo, error) {
	entry, err := r.lookup(id)
	if err != nil {
		return domain.DeviceInfo{}, err
	}

	return *entry.info.Load(), nil
}

// List returns read-only views of all devices as of their last committed
// signatures, ordered by ID. It does not wait for signing.
func (r *InMemoryDeviceRepository) List(_ context.Context) ([]domain.DeviceInfo, error) {
	r.mu.RLock()

	devices := make([]domain.DeviceInfo, 0, len(r.devices))
	for _, entry := range r.devices {
		devices = append(devices, *entry.info.Load())
	}

	r.mu.RUnlock()

	slices.SortFunc(devices, func(a, b domain.DeviceInfo) int {
		return bytes.Compare(a.ID[:], b.ID[:])
	})

	return devices, nil
}

// Sign locks the device and returns the signature stored under
// idempotencyKey, if any. Otherwise it runs fn on a copy of the device and,
// if fn succeeds, stores the copy and appends the signature to the log, under
// idempotencyKey unless it is uuid.Nil. If ctx is done before the lock is
// acquired, Sign stops waiting and returns ctx.Err() without running fn.
func (r *InMemoryDeviceRepository) Sign(
	ctx context.Context,
	id, idempotencyKey uuid.UUID,
	requestFingerprint string,
	fn func(*domain.Device) (domain.Signature, error),
) (domain.Signature, error) {
	entry, err := r.lookup(id)
	if err != nil {
		return domain.Signature{}, err
	}

	if err := entry.acquire(ctx); err != nil {
		return domain.Signature{}, err
	}
	defer entry.release()

	if idempotencyKey != uuid.Nil {
		if keyed, ok := entry.byIdempotencyKey[idempotencyKey]; ok {
			if keyed.requestFingerprint != requestFingerprint {
				return domain.Signature{}, domain.ErrIdempotencyKeyReused
			}

			stored := entry.signatures[keyed.counter]

			return domain.Signature{Value: []byte(stored.signature), SignedData: stored.signedData}, nil
		}
	}

	working := entry.device

	signature, err := fn(&working)
	if err != nil {
		return domain.Signature{}, err
	}

	entry.device = working
	entry.publish()

	entry.signatures = append(entry.signatures, storedSignature{
		signature:  string(signature.Value),
		signedData: signature.SignedData,
	})
	if idempotencyKey != uuid.Nil {
		entry.byIdempotencyKey[idempotencyKey] = keyedSignature{
			counter:            len(entry.signatures) - 1,
			requestFingerprint: requestFingerprint,
		}
	}

	return signature, nil
}

// lookup returns the entry for id, or domain.ErrDeviceNotFound. Entries are
// never removed, so the entry stays valid after the map lock is released.
func (r *InMemoryDeviceRepository) lookup(id uuid.UUID) (*deviceEntry, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	entry, ok := r.devices[id]
	if !ok {
		return nil, domain.ErrDeviceNotFound
	}

	return entry, nil
}

// acquire locks the entry, or returns ctx.Err() if ctx is done first.
func (e *deviceEntry) acquire(ctx context.Context) error {
	select {
	case e.lock <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	// select picks at random when both cases are ready.
	if err := ctx.Err(); err != nil {
		e.release()
		return err
	}

	return nil
}

// release unlocks the entry.
func (e *deviceEntry) release() {
	<-e.lock
}

// publish stores a new snapshot of the device for readers. The caller must
// hold the lock or be the only one with access to the entry.
func (e *deviceEntry) publish() {
	info := e.device.Info()
	e.info.Store(&info)
}
