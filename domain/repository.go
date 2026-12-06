package domain

import (
	"context"

	"github.com/google/uuid"
)

// DeviceRepository stores signature devices and the signatures they created.
type DeviceRepository interface {
	// Create stores a new device, or returns ErrDeviceExists. It returns
	// ctx.Err() without storing the device if ctx is already done.
	Create(ctx context.Context, device Device) error

	// Get returns a read-only view of the device as of its last committed
	// signature, or ErrDeviceNotFound. It does not wait for a Sign in
	// progress. Only Sign gives access to a Device that can sign.
	Get(ctx context.Context, id uuid.UUID) (DeviceInfo, error)

	// List returns read-only views of all devices as of their last committed
	// signatures, ordered by ID. It does not wait for a Sign in progress.
	List(ctx context.Context) ([]DeviceInfo, error)

	// Sign runs fn with exclusive access to the device. If fn returns nil, it
	// stores fn's changes and appends the signature fn returns to the
	// device's signature log, in the same step. It returns ErrDeviceNotFound
	// for an unknown ID, and ctx.Err() without running fn if ctx is done
	// before fn starts, including while it waits for the device. fn must call
	// Device.Sign exactly once and must not call the repository.
	//
	// An idempotencyKey other than uuid.Nil is stored with the signature and
	// needs a non-empty requestFingerprint that identifies the request. If
	// it is already stored for the device, Sign returns that signature
	// without running fn, or ErrIdempotencyKeyReused if requestFingerprint
	// differs from the one stored with it.
	Sign(
		ctx context.Context,
		id, idempotencyKey uuid.UUID,
		requestFingerprint string,
		fn func(device *Device) (Signature, error),
	) (Signature, error)
}
