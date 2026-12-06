package api_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// stubDevices is an api.DeviceService that returns err from every call.
// When listEntered is set, ListDevices signals on it and then blocks until
// listRelease is closed.
type stubDevices struct {
	err         error
	listEntered chan<- struct{}
	listRelease <-chan struct{}
}

func (s *stubDevices) CreateDevice(context.Context, uuid.UUID, domain.Algorithm, string) (domain.DeviceInfo, error) {
	return domain.DeviceInfo{}, s.err
}

func (s *stubDevices) GetDevice(context.Context, uuid.UUID) (domain.DeviceInfo, error) {
	return domain.DeviceInfo{}, s.err
}

func (s *stubDevices) ListDevices(context.Context) ([]domain.DeviceInfo, error) {
	if s.listEntered != nil {
		s.listEntered <- struct{}{}

		<-s.listRelease
	}

	return nil, s.err
}

func (s *stubDevices) SignTransaction(context.Context, uuid.UUID, string, uuid.UUID) (domain.Signature, error) {
	return domain.Signature{}, s.err
}

// receive returns the next value from ch, or fails the test if none arrives
// within five seconds.
func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a value")

		var zero T

		return zero
	}
}

// syncBuffer is a bytes.Buffer that a handler goroutine can write to while a
// test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}
