package domain

import "errors"

// Sentinel errors. Callers wrap them with %w and match them with errors.Is.
var (
	ErrDeviceNotFound       = errors.New("signature device not found")
	ErrDeviceExists         = errors.New("signature device already exists")
	ErrUnsupportedAlgorithm = errors.New("unsupported signature algorithm")
	ErrInvalidInput         = errors.New("invalid input")
	ErrIdempotencyKeyReused = errors.New("idempotency key was already used with different data")
)
