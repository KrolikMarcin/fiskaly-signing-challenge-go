package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// response is the generic API response container.
type response struct {
	Data any `json:"data"`
}

// errorResponse is the generic error API response container.
type errorResponse struct {
	Errors []string `json:"errors"`
}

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

// NewServer is a factory to instantiate a new Server.
func NewServer(config Config, devices DeviceService, logger *slog.Logger) *Server {
	return &Server{
		config:  config,
		devices: devices,
		logger:  logger,
	}
}

// Handler returns the HTTP handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v0/health", s.health)
	mux.HandleFunc("POST /api/v0/devices", s.createDevice)
	mux.HandleFunc("GET /api/v0/devices", s.listDevices)
	mux.HandleFunc("GET /api/v0/devices/{id}", s.getDevice)
	mux.HandleFunc("POST /api/v0/devices/{id}/signatures", s.signTransaction)

	return s.withRequestTimeout(mux)
}

// withRequestTimeout cancels each request's context after
// Config.RequestTimeout.
func (s *Server) withRequestTimeout(next http.Handler) http.Handler {
	if s.config.RequestTimeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.config.RequestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Run listens on the server's address and serves until ctx is cancelled; see
// Serve.
func (s *Server) Run(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.config.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.config.ListenAddress, err)
	}
	return s.Serve(ctx, listener)
}

// Serve serves on listener and blocks until ctx is cancelled, then shuts down
// gracefully: it stops accepting connections and waits for in-flight
// requests to finish, up to Config.ShutdownTimeout. It closes listener.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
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
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// writeInternalError writes a default internal error message as an HTTP response.
func writeInternalError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(http.StatusText(http.StatusInternalServerError)))
}

// writeErrorResponse takes an HTTP status code and a slice of errors
// and writes those as an HTTP error response in a structured format.
func writeErrorResponse(w http.ResponseWriter, code int, errors []string) {
	writeJSON(w, code, errorResponse{Errors: errors})
}

// writeAPIResponse takes an HTTP status code and a generic data struct
// and writes those as an HTTP response in a structured format.
func writeAPIResponse(w http.ResponseWriter, code int, data any) {
	writeJSON(w, code, response{Data: data})
}

// writeJSON writes body as JSON with the status code, or a 500 if body cannot
// be marshaled.
func writeJSON(w http.ResponseWriter, code int, body any) {
	bytes, err := json.Marshal(body)
	if err != nil {
		writeInternalError(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(bytes)
}
