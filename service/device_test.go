package service_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/persistence"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/service"
)

func newService() *service.Devices {
	return service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{
			"RSA": service.Factory(crypto.RSAKeyFactory{Bits: 1024}.Generate),
			"ECC": service.Factory(crypto.ECCKeyFactory{}.Generate),
		},
		service.DefaultConfig(),
	)
}

// stubFactory returns a factory that returns signer and counts in calls how
// often it was asked for a key pair.
func stubFactory(signer domain.Signer, calls *atomic.Int32) service.KeyFactory {
	return func() (domain.Signer, []byte, error) {
		calls.Add(1)
		return signer, []byte("pem"), nil
	}
}

type failingSigner struct{}

func (failingSigner) Sign([]byte) ([]byte, error) { return nil, errors.New("hsm unavailable") }

func newStubService(signer domain.Signer) (*service.Devices, *atomic.Int32) {
	calls := &atomic.Int32{}
	svc := service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{"STUB": stubFactory(signer, calls)},
		service.DefaultConfig(),
	)

	return svc, calls
}

func TestCreateDevice(t *testing.T) {
	ctx := context.Background()

	t.Run("creates a device with a key pair and a zero counter", func(t *testing.T) {
		svc := newService()
		id := uuid.New()

		device, err := svc.CreateDevice(ctx, id, "RSA", "till 1")
		require.NoError(t, err)

		assert.Equal(t, id, device.ID)
		assert.Equal(t, domain.Algorithm("RSA"), device.Algorithm)
		assert.Equal(t, "till 1", device.Label)
		assert.Zero(t, device.SignatureCounter)
		_, err = crypto.ParsePublicKeyPEM([]byte(device.PublicKeyPEM))
		assert.NoError(t, err)
	})

	t.Run("rejects a duplicate ID", func(t *testing.T) {
		svc := newService()
		id := uuid.New()
		_, err := svc.CreateDevice(ctx, id, "ECC", "")
		require.NoError(t, err)

		_, err = svc.CreateDevice(ctx, id, "RSA", "")

		assert.ErrorIs(t, err, domain.ErrDeviceExists)
	})

	t.Run("returns the stored device for a retry without generating a key", func(t *testing.T) {
		svc, calls := newStubService(failingSigner{})
		id := uuid.New()
		created, err := svc.CreateDevice(ctx, id, "STUB", "till 1")
		require.NoError(t, err)

		retried, err := svc.CreateDevice(ctx, id, "STUB", "till 1")

		require.NoError(t, err)
		assert.Equal(t, created, retried)
		assert.Equal(t, int32(1), calls.Load())
	})

	t.Run("rejects a duplicate ID with a different label", func(t *testing.T) {
		svc, _ := newStubService(failingSigner{})
		id := uuid.New()
		_, err := svc.CreateDevice(ctx, id, "STUB", "till 1")
		require.NoError(t, err)

		_, err = svc.CreateDevice(ctx, id, "STUB", "till 2")

		assert.ErrorIs(t, err, domain.ErrDeviceExists)
	})

	t.Run("gives concurrent creates of the same device one key pair", func(t *testing.T) {
		const requests = 8

		svc := newService()
		id := uuid.New()

		results := make([]domain.DeviceInfo, requests)

		var wg sync.WaitGroup
		for i := range requests {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()

				device, err := svc.CreateDevice(ctx, id, "ECC", "till")
				assert.NoError(t, err)

				results[i] = device
			}(i)
		}

		wg.Wait()

		for _, result := range results {
			assert.Equal(t, results[0], result)
		}
	})

	t.Run("rejects an unsupported algorithm without echoing it", func(t *testing.T) {
		_, err := newService().CreateDevice(ctx, uuid.New(), "DSA-unknown", "")

		assert.ErrorIs(t, err, domain.ErrUnsupportedAlgorithm)
		assert.NotContains(t, err.Error(), "DSA-unknown")
		assert.Contains(t, err.Error(), "ECC, RSA", "names the supported algorithms")
	})

	t.Run("rejects the nil UUID before generating a key", func(t *testing.T) {
		svc, calls := newStubService(failingSigner{})

		_, err := svc.CreateDevice(ctx, uuid.Nil, "STUB", "")

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
		assert.Zero(t, calls.Load())

		devices, err := svc.ListDevices(ctx)
		require.NoError(t, err)
		assert.Empty(t, devices)
	})

	t.Run("does not generate a key or store a device for a cancelled request", func(t *testing.T) {
		// With a free slot, select picks either case at random, so repeat
		// until both orders have been taken.
		for range 50 {
			svc, calls := newStubService(failingSigner{})
			cancelled, cancel := context.WithCancel(ctx)
			cancel()

			id := uuid.New()

			_, err := svc.CreateDevice(cancelled, id, "STUB", "")

			require.ErrorIs(t, err, context.Canceled)
			require.Contains(t, err.Error(), id.String(), "names the device")
			require.Zero(t, calls.Load())

			_, err = svc.GetDevice(ctx, id)
			require.ErrorIs(t, err, domain.ErrDeviceNotFound)
		}
	})

	t.Run("frees the key generation slot when the factory fails", func(t *testing.T) {
		var failed atomic.Bool

		factory := func() (domain.Signer, []byte, error) {
			if failed.CompareAndSwap(false, true) {
				return nil, nil, errors.New("entropy unavailable")
			}

			return failingSigner{}, []byte("pem"), nil
		}
		svc := service.New(
			persistence.NewInMemoryDeviceRepository(),
			map[domain.Algorithm]service.KeyFactory{"STUB": factory},
			service.Config{MaxConcurrentKeyGenerations: 1},
		)

		_, err := svc.CreateDevice(ctx, uuid.New(), "STUB", "")
		require.Error(t, err)

		withDeadline, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()

		_, err = svc.CreateDevice(withDeadline, uuid.New(), "STUB", "")
		assert.NoError(t, err)
	})

	t.Run("rejects an oversized label before generating a key", func(t *testing.T) {
		svc, calls := newStubService(failingSigner{})

		_, err := svc.CreateDevice(ctx, uuid.New(), "STUB", strings.Repeat("a", domain.MaxLabelBytes+1))

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
		assert.Zero(t, calls.Load())
	})

	t.Run("rejects a factory that returns no signer", func(t *testing.T) {
		svc, _ := newStubService(nil)
		id := uuid.New()

		_, err := svc.CreateDevice(ctx, id, "STUB", "")

		require.Error(t, err)
		assert.NotErrorIs(t, err, domain.ErrInvalidInput)
		_, err = svc.GetDevice(ctx, id)
		assert.ErrorIs(t, err, domain.ErrDeviceNotFound, "nothing is stored")
	})
}

// blockingFactory returns a factory that signals on entered and then blocks
// until release is closed.
func blockingFactory(entered chan<- struct{}, release <-chan struct{}) service.KeyFactory {
	return func() (domain.Signer, []byte, error) {
		entered <- struct{}{}

		<-release

		return failingSigner{}, []byte("pem"), nil
	}
}

func TestCreateDeviceLimitsConcurrentKeyGeneration(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	svc := service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{"STUB": blockingFactory(entered, release)},
		service.Config{MaxConcurrentKeyGenerations: 1},
	)

	first := make(chan error, 1)

	go func() {
		_, err := svc.CreateDevice(context.Background(), uuid.New(), "STUB", "")
		first <- err
	}()

	receive(t, entered) // the only slot is taken

	second := make(chan error, 1)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err := svc.CreateDevice(ctx, uuid.New(), "STUB", "")
		second <- err
	}()

	assert.ErrorIs(t, receive(t, second), context.DeadlineExceeded)
	assert.Empty(t, entered, "the second request generated a key")
	close(release)
	assert.NoError(t, receive(t, first))
}

// TestCreateDeviceRejectsADifferentDeviceThatWonTheRace starts two creates of
// the same ID with different labels, both past the existence check and in key
// generation, so the one whose Create loses must compare what it asked for
// with the stored device.
func TestCreateDeviceRejectsADifferentDeviceThatWonTheRace(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	svc := service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{"STUB": blockingFactory(entered, release)},
		service.Config{MaxConcurrentKeyGenerations: 2},
	)
	id := uuid.New()

	results := make(chan error, 2)

	for _, label := range []string{"till 1", "till 2"} {
		go func() {
			_, err := svc.CreateDevice(context.Background(), id, "STUB", label)
			results <- err
		}()
	}

	receive(t, entered)
	receive(t, entered)
	close(release)

	errs := []error{receive(t, results), receive(t, results)}

	var succeeded, rejected int

	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, domain.ErrDeviceExists):
			rejected++
		}
	}

	assert.Equal(t, 1, succeeded, errs)
	assert.Equal(t, 1, rejected, errs)
}

// receive returns the next value from ch, or fails the test if none arrives
// within two seconds.
func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a value")

		var zero T

		return zero
	}
}

func TestCreateDeviceStoresAKeyGeneratedForACancelledRequest(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	svc := service.New(
		persistence.NewInMemoryDeviceRepository(),
		map[domain.Algorithm]service.KeyFactory{"STUB": blockingFactory(entered, release)},
		service.DefaultConfig(),
	)
	id := uuid.New()
	ctx, cancel := context.WithCancel(context.Background())

	created := make(chan error, 1)

	go func() {
		_, err := svc.CreateDevice(ctx, id, "STUB", "")
		created <- err
	}()

	receive(t, entered) // the key is being generated
	cancel()
	close(release)

	require.NoError(t, receive(t, created))

	retried, err := svc.CreateDevice(context.Background(), id, "STUB", "")
	require.NoError(t, err)
	assert.Equal(t, id, retried.ID)
	assert.Empty(t, entered, "the retry generated a second key")
}

func TestGetAndListDevices(t *testing.T) {
	ctx := context.Background()
	svc := newService()

	_, err := svc.GetDevice(ctx, uuid.New())
	assert.ErrorIs(t, err, domain.ErrDeviceNotFound)

	for range 3 {
		_, err := svc.CreateDevice(ctx, uuid.New(), "ECC", "")
		require.NoError(t, err)
	}

	devices, err := svc.ListDevices(ctx)
	require.NoError(t, err)
	assert.Len(t, devices, 3)
}

func TestSignTransaction(t *testing.T) {
	ctx := context.Background()

	t.Run("starts the chain with the canonical device ID and continues it", func(t *testing.T) {
		svc := newService()
		device, err := svc.CreateDevice(ctx, uuid.New(), "ECC", "")
		require.NoError(t, err)

		first, err := svc.SignTransaction(ctx, device.ID, "a", uuid.Nil)
		require.NoError(t, err)
		second, err := svc.SignTransaction(ctx, device.ID, "b", uuid.Nil)
		require.NoError(t, err)

		assert.Equal(t, "0_a_"+base64.StdEncoding.EncodeToString([]byte(device.ID.String())), first.SignedData)
		assert.Equal(t, "1_b_"+base64.StdEncoding.EncodeToString(first.Value), second.SignedData)
	})

	t.Run("reports an unknown device", func(t *testing.T) {
		_, err := newService().SignTransaction(ctx, uuid.New(), "data", uuid.Nil)

		assert.ErrorIs(t, err, domain.ErrDeviceNotFound)
	})

	t.Run("rejects empty data even for an unknown device", func(t *testing.T) {
		_, err := newService().SignTransaction(ctx, uuid.New(), "", uuid.Nil)

		assert.ErrorIs(t, err, domain.ErrInvalidInput)
	})

	t.Run("rejects data over the configured limit", func(t *testing.T) {
		svc := service.New(
			persistence.NewInMemoryDeviceRepository(),
			map[domain.Algorithm]service.KeyFactory{"ECC": service.Factory(crypto.ECCKeyFactory{}.Generate)},
			service.Config{MaxDataBytes: 4},
		)
		device, err := svc.CreateDevice(ctx, uuid.New(), "ECC", "")
		require.NoError(t, err)

		_, err = svc.SignTransaction(ctx, device.ID, "12345", uuid.Nil)
		assert.ErrorIs(t, err, domain.ErrInvalidInput)
		assert.Contains(t, err.Error(), "must not exceed 4 bytes")

		_, err = svc.SignTransaction(ctx, device.ID, "1234", uuid.Nil)
		assert.NoError(t, err, "data at the limit is accepted")
	})

	t.Run("names the device once when the signer fails", func(t *testing.T) {
		svc, _ := newStubService(failingSigner{})
		device, err := svc.CreateDevice(ctx, uuid.New(), "STUB", "")
		require.NoError(t, err)

		_, err = svc.SignTransaction(ctx, device.ID, "data", uuid.Nil)

		require.Error(t, err)
		assert.Equal(t, 1, strings.Count(err.Error(), device.ID.String()), err.Error())
	})
}

// TestSignTransactionConcurrently proves the core guarantees of the spec
// under concurrent load on a single device: every counter value from 0 to n-1
// is used exactly once, each signed data chains to the previous signature
// (base64(id) for the first), and every signature verifies against the
// device's public key.
func TestSignTransactionConcurrently(t *testing.T) {
	const signatures = 200

	for _, algorithm := range []domain.Algorithm{"RSA", "ECC"} {
		t.Run(string(algorithm), func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			svc := newService()
			device, err := svc.CreateDevice(ctx, uuid.New(), algorithm, "")
			require.NoError(t, err)

			results := make([]domain.Signature, signatures)

			var wg sync.WaitGroup
			for i := range signatures {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()

					signature, err := svc.SignTransaction(ctx, device.ID, fmt.Sprintf("tx-%d", i), uuid.Nil)
					assert.NoError(t, err)

					results[i] = signature
				}(i)
			}

			wg.Wait()

			// request is the index of the caller that got each counter.
			request := make(map[uint64]int, signatures)

			for i, result := range results {
				counter := counterOf(t, result.SignedData)
				_, duplicate := request[counter]
				require.False(t, duplicate, "counter %d used twice", counter)
				request[counter] = i
			}

			previous := base64.StdEncoding.EncodeToString([]byte(device.ID.String()))

			for counter := range uint64(signatures) {
				i, ok := request[counter]
				require.True(t, ok, "gap: counter %d missing", counter)

				result := results[i]
				assert.Equal(t, fmt.Sprintf("%d_tx-%d_%s", counter, i, previous), result.SignedData,
					"counter %d: wrong data or chain", counter)
				assert.NoError(t, crypto.Verify([]byte(device.PublicKeyPEM), []byte(result.SignedData), result.Value),
					"counter %d", counter)
				previous = base64.StdEncoding.EncodeToString(result.Value)
			}

			stored, err := svc.GetDevice(ctx, device.ID)
			require.NoError(t, err)
			assert.Equal(t, uint64(signatures), stored.SignatureCounter)
		})
	}
}

func counterOf(t *testing.T, signedData string) uint64 {
	t.Helper()

	prefix, _, found := strings.Cut(signedData, "_")
	require.True(t, found, "malformed signed data %q", signedData)

	counter, err := strconv.ParseUint(prefix, 10, 64)
	require.NoError(t, err, "malformed signed data %q", signedData)

	return counter
}

func TestSignTransactionWithIdempotencyKey(t *testing.T) {
	ctx := context.Background()

	t.Run("returns the first signature for a retry", func(t *testing.T) {
		svc := newService()
		device, err := svc.CreateDevice(ctx, uuid.New(), "ECC", "")
		require.NoError(t, err)

		key1, key2 := uuid.New(), uuid.New()

		first, err := svc.SignTransaction(ctx, device.ID, "a", key1)
		require.NoError(t, err)
		retry, err := svc.SignTransaction(ctx, device.ID, "a", key1)
		require.NoError(t, err)
		next, err := svc.SignTransaction(ctx, device.ID, "b", key2)
		require.NoError(t, err)

		assert.Equal(t, first, retry)
		assert.Equal(t, "1_b_"+base64.StdEncoding.EncodeToString(first.Value), next.SignedData)

		stored, err := svc.GetDevice(ctx, device.ID)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), stored.SignatureCounter)
	})

	t.Run("rejects a repeated key with different data", func(t *testing.T) {
		svc := newService()
		device, err := svc.CreateDevice(ctx, uuid.New(), "ECC", "")
		require.NoError(t, err)

		key := uuid.New()

		_, err = svc.SignTransaction(ctx, device.ID, "a", key)
		require.NoError(t, err)
		_, err = svc.SignTransaction(ctx, device.ID, "b", key)

		assert.ErrorIs(t, err, domain.ErrIdempotencyKeyReused)
	})
}
