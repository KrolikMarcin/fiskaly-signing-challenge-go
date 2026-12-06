package persistence_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/persistence"
)

var (
	idA = uuid.MustParse("00000000-0000-4000-8000-00000000000a")
	idB = uuid.MustParse("00000000-0000-4000-8000-00000000000b")

	key1 = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	key2 = uuid.MustParse("00000000-0000-4000-8000-000000000002")
)

// stubSigner returns the SHA-256 digest of its input, a fixed-size signature.
type stubSigner struct{}

func (stubSigner) Sign(data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	return digest[:], nil
}

func newDevice(t *testing.T, id uuid.UUID, label string) domain.Device {
	t.Helper()

	device, err := domain.NewDevice(id, "STUB", label, stubSigner{}, []byte("pem"))
	require.NoError(t, err)

	return device
}

// signWith returns a Sign callback that signs data and counts how often it ran.
func signWith(data string, runs *int) func(*domain.Device) (domain.Signature, error) {
	return func(device *domain.Device) (domain.Signature, error) {
		*runs++
		return device.Sign(data)
	}
}

// signTx signs "tx" with the device.
func signTx(device *domain.Device) (domain.Signature, error) {
	return device.Sign("tx")
}

// holdDevice starts a Sign on id whose fn signs once and then blocks until
// the returned release function is called. It returns once fn is running.
// release waits for the Sign to finish and checks its error.
func holdDevice(t *testing.T, repo *persistence.InMemoryDeviceRepository, id uuid.UUID) (release func()) {
	t.Helper()

	entered := make(chan struct{})
	unblock := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		_, err := repo.Sign(context.Background(), id, uuid.Nil, "", func(device *domain.Device) (domain.Signature, error) {
			signature, err := signTx(device)
			if err != nil {
				return domain.Signature{}, err
			}

			close(entered)
			<-unblock

			return signature, nil
		})
		done <- err
	}()

	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("Sign returned before fn blocked: %v", err)
	}

	var once sync.Once

	release = func() {
		once.Do(func() {
			close(unblock)
			assert.NoError(t, <-done)
		})
	}
	t.Cleanup(release)

	return release
}

func newRepoWith(t *testing.T, devices ...domain.Device) *persistence.InMemoryDeviceRepository {
	t.Helper()

	repo := persistence.NewInMemoryDeviceRepository()
	for _, device := range devices {
		require.NoError(t, repo.Create(context.Background(), device))
	}

	return repo
}

func TestCreateAndGet(t *testing.T) {
	ctx := context.Background()
	repo := newRepoWith(t, newDevice(t, idA, "a"))

	device, err := repo.Get(ctx, idA)

	require.NoError(t, err)
	assert.Equal(t, "a", device.Label)
}

func TestCreateRejectsDuplicateID(t *testing.T) {
	repo := newRepoWith(t, newDevice(t, idA, "original"))

	err := repo.Create(context.Background(), newDevice(t, idA, "replacement"))

	assert.ErrorIs(t, err, domain.ErrDeviceExists)
	device, err := repo.Get(context.Background(), idA)
	require.NoError(t, err)
	assert.Equal(t, "original", device.Label)
}

func TestCreateWithCancelledContextStoresNothing(t *testing.T) {
	repo := newRepoWith(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := repo.Create(ctx, newDevice(t, idA, ""))

	assert.ErrorIs(t, err, context.Canceled)
	_, err = repo.Get(context.Background(), idA)
	assert.ErrorIs(t, err, domain.ErrDeviceNotFound)
}

func TestUnknownIDReturnsNotFound(t *testing.T) {
	ctx := context.Background()
	repo := newRepoWith(t)

	_, err := repo.Get(ctx, idA)
	assert.ErrorIs(t, err, domain.ErrDeviceNotFound)

	_, err = repo.Sign(ctx, idA, uuid.Nil, "", signTx)
	assert.ErrorIs(t, err, domain.ErrDeviceNotFound)
}

func TestGetReturnsStoredState(t *testing.T) {
	ctx := context.Background()
	repo := newRepoWith(t, newDevice(t, idA, "a"))
	_, err := repo.Sign(ctx, idA, uuid.Nil, "", signTx)
	require.NoError(t, err)

	device, err := repo.Get(ctx, idA)

	require.NoError(t, err)
	assert.Equal(t, domain.DeviceInfo{
		ID:               idA,
		Algorithm:        "STUB",
		Label:            "a",
		SignatureCounter: 1,
		PublicKeyPEM:     "pem",
	}, device)
}

func TestListReturnsDevicesOrderedByID(t *testing.T) {
	repo := newRepoWith(t, newDevice(t, idB, ""), newDevice(t, idA, ""))

	devices, err := repo.List(context.Background())

	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.Equal(t, idA, devices[0].ID)
	assert.Equal(t, idB, devices[1].ID)
}

// TestReadsDoNotWaitForSigning reads a device while a signature is being
// computed: the read returns at once, with the last committed state.
func TestReadsDoNotWaitForSigning(t *testing.T) {
	ctx := context.Background()
	repo := newRepoWith(t, newDevice(t, idA, ""))
	release := holdDevice(t, repo, idA) // signs, but has not committed

	read := make(chan []domain.DeviceInfo, 1)

	go func() {
		device, err := repo.Get(ctx, idA)
		assert.NoError(t, err)
		devices, err := repo.List(ctx)
		assert.NoError(t, err)

		read <- append(devices, device)
	}()

	select {
	case devices := <-read:
		require.Len(t, devices, 2)
		assert.Zero(t, devices[0].SignatureCounter, "List sees an uncommitted signature")
		assert.Zero(t, devices[1].SignatureCounter, "Get sees an uncommitted signature")
	case <-time.After(time.Second):
		t.Fatal("a read waited for signing")
	}

	release()

	device, err := repo.Get(ctx, idA)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), device.SignatureCounter, "the commit is visible")
}

func TestSign(t *testing.T) {
	t.Run("stores the device and appends the signature to the log", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int

		first, err := repo.Sign(ctx, idA, uuid.Nil, "", signWith("a", &runs))
		require.NoError(t, err)
		second, err := repo.Sign(ctx, idA, uuid.Nil, "", signWith("b", &runs))
		require.NoError(t, err)

		// The second signature chains to the stored first one.
		assert.Equal(t, "1_b_"+base64.StdEncoding.EncodeToString(first.Value), second.SignedData)

		device, err := repo.Get(ctx, idA)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), device.SignatureCounter)
		assert.Equal(t, []domain.Signature{first, second}, repo.SignatureLog(idA))
	})

	t.Run("discards changes when fn fails", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))
		fnErr := errors.New("signing failed")

		_, err := repo.Sign(ctx, idA, key1, "fp", func(device *domain.Device) (domain.Signature, error) {
			if _, err := signTx(device); err != nil {
				return domain.Signature{}, err
			}

			return domain.Signature{}, fnErr
		})
		require.ErrorIs(t, err, fnErr)

		device, err := repo.Get(ctx, idA)
		require.NoError(t, err)
		assert.Zero(t, device.SignatureCounter)
		assert.Empty(t, repo.SignatureLog(idA))

		// The key was not stored, so a retry signs.
		var runs int

		retry, err := repo.Sign(ctx, idA, key1, "fp", signWith("tx", &runs))
		require.NoError(t, err)
		assert.Equal(t, 1, runs)
		assert.True(t, strings.HasPrefix(retry.SignedData, "0_tx_"), retry.SignedData)
	})

	t.Run("stops waiting and does not run fn when the context is cancelled", func(t *testing.T) {
		repo := newRepoWith(t, newDevice(t, idA, ""))
		release := holdDevice(t, repo, idA)
		ctx, cancel := context.WithCancel(context.Background())

		var runs int

		waiting := make(chan error, 1)

		go func() {
			_, err := repo.Sign(ctx, idA, uuid.Nil, "", signWith("tx", &runs))
			waiting <- err
		}()

		time.Sleep(50 * time.Millisecond) // let the waiter block on the device lock
		cancel()

		// The device is still held, so the waiter can only return by giving up.
		select {
		case err := <-waiting:
			assert.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("Sign kept waiting for the device after its context was cancelled")
		}

		release()
		assert.Zero(t, runs, "fn ran for a cancelled request")
		assert.Len(t, repo.SignatureLog(idA), 1, "only the held signature is stored")
	})

	t.Run("does not run fn when the context is already done", func(t *testing.T) {
		// With a free device, select picks either case at random, so repeat
		// until both orders have been taken.
		for range 50 {
			repo := newRepoWith(t, newDevice(t, idA, ""))
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			var runs int

			_, err := repo.Sign(ctx, idA, uuid.Nil, "", signWith("tx", &runs))

			require.ErrorIs(t, err, context.Canceled)
			require.Zero(t, runs)
			require.Empty(t, repo.SignatureLog(idA))
		}
	})

	t.Run("serializes concurrent signing with the same device", func(t *testing.T) {
		const signatures = 500

		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""), newDevice(t, idB, ""))

		var wg sync.WaitGroup

		for range signatures {
			for _, id := range []uuid.UUID{idA, idB} {
				wg.Add(1)
				go func(id uuid.UUID) {
					defer wg.Done()

					_, err := repo.Sign(ctx, id, uuid.Nil, "", signTx)
					assert.NoError(t, err)
				}(id)
			}
			// Readers run concurrently with writers; the race detector checks them.
			wg.Add(1)
			go func() {
				defer wg.Done()

				_, err := repo.List(ctx)
				assert.NoError(t, err)
			}()
		}

		wg.Wait()

		for _, id := range []uuid.UUID{idA, idB} {
			device, err := repo.Get(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, uint64(signatures), device.SignatureCounter, id)

			// The log holds every signature, in counter order, each chained
			// to the one before.
			log := repo.SignatureLog(id)
			require.Len(t, log, signatures, id)

			previous := base64.StdEncoding.EncodeToString([]byte(id.String()))
			for i, entry := range log {
				require.Equal(t, fmt.Sprintf("%d_tx_%s", i, previous), entry.SignedData, "%s entry %d", id, i)
				previous = base64.StdEncoding.EncodeToString(entry.Value)
			}
		}
	})
}

func TestSignWithIdempotencyKey(t *testing.T) {
	t.Run("returns the stored signature for a repeated key", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int

		first, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)

		first.Value[0] ^= 0xff // a caller changing its result must not change the log
		replay, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)

		first.Value[0] ^= 0xff
		assert.Equal(t, first, replay)
		assert.Equal(t, 1, runs)
		assert.Len(t, repo.SignatureLog(idA), 1)
	})

	t.Run("replays a key after other signatures", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int

		first, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)
		_, err = repo.Sign(ctx, idA, uuid.Nil, "", signWith("b", &runs))
		require.NoError(t, err)
		_, err = repo.Sign(ctx, idA, key2, "fp-c", signWith("c", &runs))
		require.NoError(t, err)
		replay, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)

		assert.Equal(t, first, replay)
		assert.Equal(t, 3, runs)
	})

	t.Run("signs again for a different key or no key", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int

		for _, key := range []uuid.UUID{key1, key2, uuid.Nil, uuid.Nil} {
			_, err := repo.Sign(ctx, idA, key, "fp-a", signWith("a", &runs))
			require.NoError(t, err)
		}

		assert.Equal(t, 4, runs)
		assert.Len(t, repo.SignatureLog(idA), 4)
	})

	t.Run("scopes keys to the device", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""), newDevice(t, idB, ""))

		var runs int

		_, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)
		_, err = repo.Sign(ctx, idB, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)

		assert.Equal(t, 2, runs)
	})

	t.Run("rejects a repeated key with a different fingerprint", func(t *testing.T) {
		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int

		_, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
		require.NoError(t, err)
		_, err = repo.Sign(ctx, idA, key1, "fp-b", signWith("b", &runs))

		assert.ErrorIs(t, err, domain.ErrIdempotencyKeyReused)
		assert.Equal(t, 1, runs)
		assert.Len(t, repo.SignatureLog(idA), 1)
	})

	t.Run("signs once for concurrent requests with the same key", func(t *testing.T) {
		const requests = 100

		ctx := context.Background()
		repo := newRepoWith(t, newDevice(t, idA, ""))

		var runs int // only written under the device lock

		results := make([]domain.Signature, requests)

		var wg sync.WaitGroup
		for i := range requests {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()

				signature, err := repo.Sign(ctx, idA, key1, "fp-a", signWith("a", &runs))
				assert.NoError(t, err)

				results[i] = signature
			}(i)
		}

		wg.Wait()

		assert.Equal(t, 1, runs)

		for _, result := range results {
			assert.Equal(t, results[0], result)
		}

		assert.Len(t, repo.SignatureLog(idA), 1)
	})
}
