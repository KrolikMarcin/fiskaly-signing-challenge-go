// Package domain holds the signature device model, its chaining rule, input
// validation and the repository interface it is stored behind.
package domain

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// Algorithm names a signature algorithm, such as "RSA" or "ECC".
type Algorithm string

// Signer signs data with a device's private key. Implementations must be safe
// for concurrent use.
type Signer interface {
	Sign(data []byte) ([]byte, error)
}

// Device is a signature device: its key pair and the state that chains its
// signatures. Only Sign changes it. Byte data is held in strings, so copies of
// a Device share no mutable state.
type Device struct {
	id               uuid.UUID
	algorithm        Algorithm
	label            string
	signatureCounter uint64
	lastSignature    string // raw signature bytes
	publicKeyPEM     string
	signer           Signer
}

// DeviceInfo is a read-only view of a device, without its signer.
type DeviceInfo struct {
	ID               uuid.UUID
	Algorithm        Algorithm
	Label            string
	SignatureCounter uint64
	PublicKeyPEM     string
}

// ID returns the device's ID.
func (d *Device) ID() uuid.UUID {
	return d.id
}

// Info returns a read-only view of the device.
func (d *Device) Info() DeviceInfo {
	return DeviceInfo{
		ID:               d.id,
		Algorithm:        d.algorithm,
		Label:            d.label,
		SignatureCounter: d.signatureCounter,
		PublicKeyPEM:     d.publicKeyPEM,
	}
}

// Signature is the result of signing data with a device.
type Signature struct {
	Value      []byte // raw signature
	SignedData string // "<signature_counter>_<data_to_be_signed>_<last_signature_base64>"
}

// MaxLabelBytes is the maximum length of a device label.
const MaxLabelBytes = 256

// errNilSigner reports a device built without a signer; errNilDeviceID
// rejects the nil UUID as a device ID.
var (
	errNilSigner   = errors.New("device has no signer")
	errNilDeviceID = fmt.Errorf("%w: device id must not be the nil UUID", ErrInvalidInput)
)

// NewDevice validates the input and creates a device with a zero signature
// counter.
func NewDevice(id uuid.UUID, algorithm Algorithm, label string, signer Signer, publicKeyPEM []byte) (Device, error) {
	if err := ValidateDeviceID(id); err != nil {
		return Device{}, err
	}

	if err := ValidateLabel(label); err != nil {
		return Device{}, err
	}

	if signer == nil {
		return Device{}, errNilSigner
	}

	return Device{
		id:           id,
		algorithm:    algorithm,
		label:        label,
		publicKeyPEM: string(publicKeyPEM),
		signer:       signer,
	}, nil
}

// ParseDeviceID parses a device ID. It must be a UUID other than the nil UUID,
// in the hyphenated 36-character form, in any case.
func ParseDeviceID(s string) (uuid.UUID, error) {
	id, err := parseUUID(s)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: device id is not a valid UUID", ErrInvalidInput)
	}

	if err := ValidateDeviceID(id); err != nil {
		return uuid.Nil, err
	}

	return id, nil
}

// ValidateDeviceID checks that id is not the nil UUID.
func ValidateDeviceID(id uuid.UUID) error {
	if id == uuid.Nil {
		return errNilDeviceID
	}

	return nil
}

// ValidateLabel checks that label is at most MaxLabelBytes long.
func ValidateLabel(label string) error {
	if len(label) > MaxLabelBytes {
		return fmt.Errorf("%w: label must not exceed %d bytes", ErrInvalidInput, MaxLabelBytes)
	}

	return nil
}

// ParseIdempotencyKey parses an idempotency key. It must be a UUID other than
// the nil UUID, which stands for no key, in the hyphenated 36-character form,
// in any case.
func ParseIdempotencyKey(s string) (uuid.UUID, error) {
	key, err := parseUUID(s)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: idempotency key is not a valid UUID", ErrInvalidInput)
	}

	if key == uuid.Nil {
		return uuid.Nil, fmt.Errorf("%w: idempotency key must not be the nil UUID", ErrInvalidInput)
	}

	return key, nil
}

// parseUUID parses a UUID in the hyphenated 36-character form. uuid.Parse
// also accepts the braced, URN and unhyphenated forms.
func parseUUID(s string) (uuid.UUID, error) {
	if len(s) != 36 {
		return uuid.Nil, errors.New("not a hyphenated UUID")
	}

	return uuid.Parse(s)
}

// ValidateDataToBeSigned checks that data is not empty.
func ValidateDataToBeSigned(data string) error {
	if data == "" {
		return fmt.Errorf("%w: data to be signed must not be empty", ErrInvalidInput)
	}

	return nil
}

// Sign signs "<signature_counter>_<data>_<last_signature_base64>" and advances
// the device: the new signature becomes the last signature and the counter is
// incremented. If signing fails, the device is unchanged. Sign is not safe for
// concurrent use; run it inside DeviceRepository.Sign.
func (d *Device) Sign(data string) (Signature, error) {
	if err := ValidateDataToBeSigned(data); err != nil {
		return Signature{}, err
	}

	if d.signer == nil {
		return Signature{}, errNilSigner
	}

	securedData := fmt.Sprintf("%d_%s_%s", d.signatureCounter, data, d.lastSignatureBase64())

	signature, err := d.signer.Sign([]byte(securedData))
	if err != nil {
		return Signature{}, fmt.Errorf("sign: %w", err)
	}

	d.lastSignature = string(signature)
	d.signatureCounter++

	return Signature{Value: signature, SignedData: securedData}, nil
}

// lastSignatureBase64 returns the last signature in base64, or the device ID's
// canonical string form (lowercase, hyphenated) in base64 if nothing has been
// signed yet.
func (d *Device) lastSignatureBase64() string {
	if d.signatureCounter == 0 {
		return base64.StdEncoding.EncodeToString([]byte(d.id.String()))
	}

	return base64.StdEncoding.EncodeToString([]byte(d.lastSignature))
}
