// Package api exposes the signature device use cases as a REST API under
// /api/v0.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// DeviceService is the set of use cases the HTTP layer exposes.
type DeviceService interface {
	CreateDevice(ctx context.Context, id uuid.UUID, algorithm domain.Algorithm, label string) (domain.DeviceInfo, error)
	GetDevice(ctx context.Context, id uuid.UUID) (domain.DeviceInfo, error)
	ListDevices(ctx context.Context) ([]domain.DeviceInfo, error)
	SignTransaction(ctx context.Context, deviceID uuid.UUID, data string, idempotencyKey uuid.UUID) (domain.Signature, error)
}

// Server manages HTTP requests and dispatches them to the appropriate services.
type Server struct {
	config  Config
	devices DeviceService
	logger  *slog.Logger
}

// NewServer is a factory to instantiate a new Server. Unset fields of config
// take their values from DefaultConfig; a nil logger means slog.Default().
func NewServer(config Config, devices DeviceService, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	return &Server{
		config:  config.withDefaults(),
		devices: devices,
		logger:  logger,
	}
}

// Run listens on the server's address and serves until ctx is cancelled; see
// Serve.
func (s *Server) Run(ctx context.Context) error {
	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(ctx, "tcp", s.config.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.config.ListenAddress, err)
	}

	return s.Serve(ctx, listener)
}

// Serve serves on listener and blocks until ctx is cancelled, then shuts down
// gracefully: it stops accepting connections and waits for in-flight
// requests to finish, up to Config.ShutdownTimeout; connections still active
// after that are closed. It closes listener.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	s.logger.Info("listening", "address", listener.Addr().String())
	server := &http.Server{
		Handler:           s.Handler(),
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelError),
		ReadHeaderTimeout: s.config.ReadHeaderTimeout,
		ReadTimeout:       s.config.ReadTimeout,
		WriteTimeout:      s.config.WriteTimeout,
		IdleTimeout:       s.config.IdleTimeout,
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve on %s: %w", listener.Addr(), err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down")
	// ctx is already done, so in-flight requests get a fresh timeout.
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config.ShutdownTimeout)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		return errors.Join(fmt.Errorf("shutdown: %w", err), server.Close())
	}

	return nil
}
