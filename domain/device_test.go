package domain_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// canonicalDeviceID is deviceID in canonical form, the form the base case
// signs.
const canonicalDeviceID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"

var deviceID = uuid.MustParse(canonicalDeviceID)

// fakeSigner returns the SHA-256 digest of its input, a fixed-size signature
// tests can predict. While *err is non-nil it fails with that error.
type fakeSigner struct {
	err *error
}

func (s fakeSigner) Sign(data []byte) ([]byte, error) {
	if s.err != nil && *s.err != nil {
		return nil, *s.err
	}

	digest := sha256.Sum256(data)

	return digest[:], nil
}

func newDevice(t *testing.T, signer fakeSigner) domain.Device {
	t.Helper()

	device, err := domain.NewDevice(deviceID, "ECC", "my device", signer, []byte("pem"))
	require.NoError(t, err)

	return device
}

// firstSignedData is the secured data of a device's first signature.
func firstSignedData(data string) string {
	return "0_" + data + "_" + base64.StdEncoding.EncodeToString([]byte(canonicalDeviceID))
}

func TestNewDevice(t *testing.T) {
	t.Run("starts with a zero counter", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})

		assert.Equal(t, deviceID, device.ID())
		assert.Equal(t, domain.DeviceInfo{
			ID:           deviceID,
			Algorithm:    "ECC",
			Label:        "my device",
			PublicKeyPEM: "pem",
		}, device.Info())
	})

	t.Run("rejects the nil UUID", func(t *testing.T) {
		_, err := domain.NewDevice(uuid.Nil, "RSA", "", fakeSigner{}, nil)

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
	})

	t.Run("accepts a label of the maximum length", func(t *testing.T) {
		label := strings.Repeat("a", domain.MaxLabelBytes)

		device, err := domain.NewDevice(deviceID, "RSA", label, fakeSigner{}, nil)

		require.NoError(t, err)
		assert.Equal(t, label, device.Info().Label)
	})

	t.Run("rejects a label over the maximum length", func(t *testing.T) {
		_, err := domain.NewDevice(deviceID, "RSA", strings.Repeat("a", domain.MaxLabelBytes+1), fakeSigner{}, nil)

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
	})

	t.Run("rejects a nil signer as a server fault, not invalid input", func(t *testing.T) {
		_, err := domain.NewDevice(deviceID, "RSA", "", nil, nil)

		require.Error(t, err)
		assert.NotErrorIs(t, err, domain.ErrInvalidInput)
	})

	t.Run("keeps no reference to the caller's public key bytes", func(t *testing.T) {
		publicKeyPEM := []byte("pem")
		device, err := domain.NewDevice(deviceID, "RSA", "", fakeSigner{}, publicKeyPEM)
		require.NoError(t, err)

		publicKeyPEM[0] = 'X'

		assert.Equal(t, "pem", device.Info().PublicKeyPEM)
	})
}

func TestDeviceInfo(t *testing.T) {
	device := newDevice(t, fakeSigner{})
	_, err := device.Sign("tx data")
	require.NoError(t, err)

	assert.Equal(t, domain.DeviceInfo{
		ID:               deviceID,
		Algorithm:        "ECC",
		Label:            "my device",
		SignatureCounter: 1,
		PublicKeyPEM:     "pem",
	}, device.Info())
}

func TestDeviceSign(t *testing.T) {
	t.Run("first signature uses the base64-encoded device ID", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})

		signature, err := device.Sign("tx data")
		require.NoError(t, err)

		assert.Equal(t, firstSignedData("tx data"), signature.SignedData)
		digest := sha256.Sum256([]byte(firstSignedData("tx data")))
		assert.Equal(t, digest[:], signature.Value)
	})

	t.Run("each signature chains to the previous one and increments the counter", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})

		first, err := device.Sign("a")
		require.NoError(t, err)
		second, err := device.Sign("b")
		require.NoError(t, err)

		assert.Equal(t, "1_b_"+base64.StdEncoding.EncodeToString(first.Value), second.SignedData)
		assert.Equal(t, uint64(2), device.Info().SignatureCounter)
	})

	t.Run("data may contain the separator", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})

		signature, err := device.Sign("a_b_c")
		require.NoError(t, err)

		assert.Equal(t, firstSignedData("a_b_c"), signature.SignedData)
	})

	t.Run("rejects empty data without changing the device", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})

		_, err := device.Sign("")

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
		assert.Zero(t, device.Info().SignatureCounter)
	})

	t.Run("leaves the device unchanged when the signer fails", func(t *testing.T) {
		signerErr := errors.New("hsm unavailable")
		failWith := signerErr
		device := newDevice(t, fakeSigner{err: &failWith})

		_, err := device.Sign("tx data")

		assert.ErrorIs(t, err, signerErr)
		assert.NotContains(t, err.Error(), canonicalDeviceID, "callers add the device ID")
		assert.Zero(t, device.Info().SignatureCounter)

		// The next signature is still the first one of the chain.
		failWith = nil
		signature, err := device.Sign("tx data")
		require.NoError(t, err)
		assert.Equal(t, firstSignedData("tx data"), signature.SignedData)
	})

	t.Run("the caller cannot change the chain through the returned signature", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})
		first, err := device.Sign("a")
		require.NoError(t, err)

		original := bytes.Clone(first.Value)

		first.Value[0] ^= 0xff

		second, err := device.Sign("b")
		require.NoError(t, err)
		assert.Equal(t, "1_b_"+base64.StdEncoding.EncodeToString(original), second.SignedData)
	})

	t.Run("copies of a device evolve independently", func(t *testing.T) {
		device := newDevice(t, fakeSigner{})
		_, err := device.Sign("a")
		require.NoError(t, err)

		snapshot := device

		_, err = device.Sign("b")
		require.NoError(t, err)

		assert.Equal(t, uint64(1), snapshot.Info().SignatureCounter)
		third, err := snapshot.Sign("c")
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(third.SignedData, "1_c_"), third.SignedData)
	})

	t.Run("the zero device returns an error instead of panicking", func(t *testing.T) {
		var device domain.Device

		_, err := device.Sign("tx data")

		require.Error(t, err)
		assert.NotErrorIs(t, err, domain.ErrInvalidInput)
	})
}

func TestParseDeviceID(t *testing.T) {
	t.Run("accepts any case", func(t *testing.T) {
		id, err := domain.ParseDeviceID("3F2504E0-4F89-41D3-9A0C-0305E82C3301")

		require.NoError(t, err)
		assert.Equal(t, deviceID, id)
	})

	invalid := map[string]string{
		"empty":        "",
		"not a UUID":   "till-1-not-a-uuid",
		"nil UUID":     uuid.Nil.String(),
		"braced":       "{" + canonicalDeviceID + "}",
		"URN":          "urn:uuid:" + canonicalDeviceID,
		"unhyphenated": strings.ReplaceAll(canonicalDeviceID, "-", ""),
	}
	for name, input := range invalid {
		t.Run("rejects "+name+" without echoing it", func(t *testing.T) {
			_, err := domain.ParseDeviceID(input)

			require.ErrorIs(t, err, domain.ErrInvalidInput)

			if input != "" {
				assert.NotContains(t, err.Error(), input)
			}
		})
	}
}

func TestValidateDeviceID(t *testing.T) {
	assert.NoError(t, domain.ValidateDeviceID(deviceID))
	assert.ErrorIs(t, domain.ValidateDeviceID(uuid.Nil), domain.ErrInvalidInput)
}

func TestParseIdempotencyKey(t *testing.T) {
	t.Run("accepts any case", func(t *testing.T) {
		key, err := domain.ParseIdempotencyKey("3F2504E0-4F89-41D3-9A0C-0305E82C3301")

		require.NoError(t, err)
		assert.Equal(t, deviceID, key)
	})

	invalid := map[string]string{
		"empty":        "",
		"not a UUID":   "order-42",
		"nil UUID":     uuid.Nil.String(),
		"braced":       "{" + canonicalDeviceID + "}",
		"URN":          "urn:uuid:" + canonicalDeviceID,
		"unhyphenated": strings.ReplaceAll(canonicalDeviceID, "-", ""),
	}
	for name, input := range invalid {
		t.Run("rejects "+name+" without echoing it", func(t *testing.T) {
			_, err := domain.ParseIdempotencyKey(input)

			require.ErrorIs(t, err, domain.ErrInvalidInput)

			if input != "" {
				assert.NotContains(t, err.Error(), input)
			}
		})
	}
}
