package api_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/api"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// TestServeFinishesInFlightRequestsOnShutdown cancels the context while a
// request is still being handled. Serve must stop accepting connections, let
// the request finish, and return nil.
func TestServeFinishesInFlightRequestsOnShutdown(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	devices := &stubDevices{listEntered: entered, listRelease: release}
	server := api.NewServer(api.DefaultConfig(), devices, slog.New(slog.NewTextHandler(io.Discard, nil)))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	address := listener.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, listener) }()

	type result struct {
		status int
		err    error
	}

	responses := make(chan result, 1)

	go func() {
		response, err := http.Get("http://" + address + "/api/v0/devices")
		if err != nil {
			responses <- result{err: err}
			return
		}

		response.Body.Close()

		responses <- result{status: response.StatusCode}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the request never reached the handler")
	}

	cancel()

	// Once new connections are refused, shutdown is under way while the
	// request is still running.
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			return true
		}

		conn.Close()

		return false
	}, 5*time.Second, 10*time.Millisecond)
	close(release)

	got := receive(t, responses)
	require.NoError(t, got.err)
	assert.Equal(t, http.StatusOK, got.status)
	assert.NoError(t, receive(t, served))
}

// TestServeClosesConnectionsAfterShutdownTimeout holds a request past
// ShutdownTimeout. Serve must give up waiting, close the connection and
// return the deadline error.
func TestServeClosesConnectionsAfterShutdownTimeout(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})

	t.Cleanup(func() { close(release) })

	config := api.DefaultConfig()
	config.ShutdownTimeout = 50 * time.Millisecond
	devices := &stubDevices{listEntered: entered, listRelease: release}
	server := api.NewServer(config, devices, slog.New(slog.NewTextHandler(io.Discard, nil)))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, listener) }()

	requestErr := make(chan error, 1)

	go func() {
		response, err := http.Get("http://" + listener.Addr().String() + "/api/v0/devices")
		if err == nil {
			response.Body.Close()
		}

		requestErr <- err
	}()

	receive(t, entered)
	cancel()

	assert.ErrorIs(t, receive(t, served), context.DeadlineExceeded)
	assert.Error(t, receive(t, requestErr), "the held connection is closed")
}

func TestNewServerAcceptsANilLogger(t *testing.T) {
	server := httptest.NewServer(api.NewServer(api.DefaultConfig(), &stubDevices{err: errors.New("boom")}, nil).Handler())
	t.Cleanup(server.Close)

	response, err := http.Get(server.URL + "/api/v0/devices")
	require.NoError(t, err)
	response.Body.Close()

	assert.Equal(t, http.StatusInternalServerError, response.StatusCode)
}

// panickingDevices panics when devices are listed.
type panickingDevices struct{ stubDevices }

func (*panickingDevices) ListDevices(context.Context) ([]domain.DeviceInfo, error) {
	panic("list failed")
}

// TestServeLogsHandlerPanicsThroughLogger checks that net/http's own error
// log, which reports recovered handler panics, goes to the server's logger.
func TestServeLogsHandlerPanicsThroughLogger(t *testing.T) {
	var logs syncBuffer

	server := api.NewServer(api.DefaultConfig(), &panickingDevices{}, slog.New(slog.NewJSONHandler(&logs, nil)))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())

	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, listener) }()

	response, err := http.Get("http://" + listener.Addr().String() + "/api/v0/devices")
	if err == nil {
		response.Body.Close()
	}

	cancel()
	require.NoError(t, receive(t, served))

	assert.Contains(t, logs.String(), `"level":"ERROR","msg":"http: panic serving`)
}

func TestResponsesAreCompactJSON(t *testing.T) {
	server := newTestServer(t)

	response, err := http.Get(server.URL + "/api/v0/health")
	require.NoError(t, err)

	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)

	assert.Equal(t, `{"data":{"status":"pass","version":"v0"}}`, string(body)) //nolint:testifylint // checks the exact compact encoding
}
