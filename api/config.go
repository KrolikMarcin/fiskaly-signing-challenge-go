package api

import "time"

// Config holds the HTTP server settings.
type Config struct {
	// ListenAddress is the TCP address Run listens on.
	ListenAddress string
	// ReadHeaderTimeout, ReadTimeout, WriteTimeout and IdleTimeout are passed
	// to http.Server.
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	// RequestTimeout is how long a handler may take; its context is cancelled
	// after that. Zero means no timeout.
	RequestTimeout time.Duration
	// ShutdownTimeout is how long in-flight requests may take to finish after
	// shutdown starts.
	ShutdownTimeout time.Duration
	// MaxRequestBodyBytes is the maximum size of a request body.
	MaxRequestBodyBytes int64
}

// DefaultConfig returns the settings the service runs with.
func DefaultConfig() Config {
	return Config{
		ListenAddress:       ":8080",
		ReadHeaderTimeout:   5 * time.Second,
		ReadTimeout:         10 * time.Second,
		WriteTimeout:        10 * time.Second,
		IdleTimeout:         60 * time.Second,
		RequestTimeout:      5 * time.Second,
		ShutdownTimeout:     10 * time.Second,
		MaxRequestBodyBytes: 1 << 20,
	}
}
