// Package service implements the signature device use cases on top of the
// domain model and a DeviceRepository.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// KeyFactory generates a key pair and returns a signer for it and the
// PEM-encoded public key.
type KeyFactory func() (signer domain.Signer, publicKeyPEM []byte, err error)

// Factory turns a key generator that returns a concrete signer type into a
// KeyFactory. Go does not convert function result types implicitly.
func Factory[S domain.Signer](generate func() (S, []byte, error)) KeyFactory {
	return func() (domain.Signer, []byte, error) { return generate() }
}

// Devices creates signature devices and signs transactions with them.
type Devices struct {
	repo          domain.DeviceRepository
	keyFactories  map[domain.Algorithm]KeyFactory
	supported     string // sorted algorithm names, for error messages
	config        Config
	keyGeneration chan struct{} // one slot per key generation allowed at once
}

// New creates a Devices service that supports the algorithms in keyFactories.
func New(repo domain.DeviceRepository, keyFactories map[domain.Algorithm]KeyFactory, config Config) *Devices {
	factories := maps.Clone(keyFactories)

	names := make([]string, 0, len(factories))
	for algorithm := range factories {
		names = append(names, string(algorithm))
	}

	slices.Sort(names)

	config = config.withDefaults()

	return &Devices{
		repo:          repo,
		keyFactories:  factories,
		supported:     strings.Join(names, ", "),
		config:        config,
		keyGeneration: make(chan struct{}, config.MaxConcurrentKeyGenerations),
	}
}

// CreateDevice validates the input, generates a key pair for the algorithm and
// stores a new device. If the device already exists with the same algorithm
// and label, it returns that device, so a client may retry a create whose
// response it did not receive; otherwise it returns domain.ErrDeviceExists.
// Concurrent creates of the same new device each generate a key pair; one is
// stored and the others are discarded.
func (s *Devices) CreateDevice(ctx context.Context, id uuid.UUID, algorithm domain.Algorithm, label string) (domain.DeviceInfo, error) {
	// Validate before the expensive key generation.
	if err := domain.ValidateDeviceID(id); err != nil {
		return domain.DeviceInfo{}, err
	}

	if err := domain.ValidateLabel(label); err != nil {
		return domain.DeviceInfo{}, err
	}

	factory, ok := s.keyFactories[algorithm]
	if !ok {
		return domain.DeviceInfo{}, fmt.Errorf("%w: supported algorithms are %s", domain.ErrUnsupportedAlgorithm, s.supported)
	}

	// A retry finds the device without generating another key.
	existing, err := s.repo.Get(ctx, id)
	switch {
	case err == nil:
		return sameDevice(existing, algorithm, label)
	case !errors.Is(err, domain.ErrDeviceNotFound):
		return domain.DeviceInfo{}, fmt.Errorf("get device %s: %w", id, err)
	}

	signer, publicKeyPEM, err := s.generateKey(ctx, factory)
	if err != nil {
		return domain.DeviceInfo{}, fmt.Errorf("create device %s: %w", id, err)
	}

	device, err := domain.NewDevice(id, algorithm, label, signer, publicKeyPEM)
	if err != nil {
		return domain.DeviceInfo{}, err
	}
	// Store the device even if ctx ended during key generation: the key is
	// already paid for, and a retry then finds the device.
	err = s.repo.Create(context.WithoutCancel(ctx), device)
	if errors.Is(err, domain.ErrDeviceExists) {
		// A concurrent request created the device first.
		existing, err = s.repo.Get(ctx, id)
		if err != nil {
			return domain.DeviceInfo{}, fmt.Errorf("get device %s: %w", id, err)
		}

		return sameDevice(existing, algorithm, label)
	}

	if err != nil {
		return domain.DeviceInfo{}, fmt.Errorf("create device %s: %w", id, err)
	}

	return device.Info(), nil
}

// sameDevice returns existing if it was created with algorithm and label, and
// domain.ErrDeviceExists otherwise.
func sameDevice(existing domain.DeviceInfo, algorithm domain.Algorithm, label string) (domain.DeviceInfo, error) {
	if existing.Algorithm != algorithm || existing.Label != label {
		return domain.DeviceInfo{}, domain.ErrDeviceExists
	}

	return existing, nil
}

// generateKey runs factory once a key generation slot is free. If
// ctx is done first, it returns ctx.Err() without generating a key.
func (s *Devices) generateKey(ctx context.Context, factory KeyFactory) (domain.Signer, []byte, error) {
	select {
	case s.keyGeneration <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}

	defer func() { <-s.keyGeneration }()

	// select picks at random when both cases are ready.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	signer, publicKeyPEM, err := factory()
	if err != nil {
		return nil, nil, fmt.Errorf("generate key pair: %w", err)
	}

	return signer, publicKeyPEM, nil
}

// GetDevice returns the device with the given ID.
func (s *Devices) GetDevice(ctx context.Context, id uuid.UUID) (domain.DeviceInfo, error) {
	device, err := s.repo.Get(ctx, id)
	if err != nil {
		return domain.DeviceInfo{}, fmt.Errorf("get device %s: %w", id, err)
	}

	return device, nil
}

// ListDevices returns all devices, ordered by ID.
func (s *Devices) ListDevices(ctx context.Context) ([]domain.DeviceInfo, error) {
	devices, err := s.repo.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}

	return devices, nil
}

// SignTransaction signs data with the device inside DeviceRepository.Sign, so
// reading the counter, signing and storing the result happen as one step. A
// retry with the same idempotencyKey returns the first signature; uuid.Nil
// means no key.
func (s *Devices) SignTransaction(ctx context.Context, deviceID uuid.UUID, data string, idempotencyKey uuid.UUID) (domain.Signature, error) {
	if err := domain.ValidateDataToBeSigned(data); err != nil {
		return domain.Signature{}, err
	}

	if len(data) > s.config.MaxDataBytes {
		return domain.Signature{}, fmt.Errorf("%w: data to be signed must not exceed %d bytes",
			domain.ErrInvalidInput, s.config.MaxDataBytes)
	}

	var fingerprint string
	if idempotencyKey != uuid.Nil {
		fingerprint = requestFingerprint(data)
	}

	signature, err := s.repo.Sign(ctx, deviceID, idempotencyKey, fingerprint,
		func(device *domain.Device) (domain.Signature, error) {
			return device.Sign(data)
		})
	if err != nil {
		return domain.Signature{}, fmt.Errorf("sign transaction with device %s: %w", deviceID, err)
	}

	return signature, nil
}

// requestFingerprint identifies a signing request, so a retry can be told
// apart from a reused idempotency key. It is the hex-encoded SHA-256 of data.
func requestFingerprint(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}
