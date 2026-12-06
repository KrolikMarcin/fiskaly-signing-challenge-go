package api

import "time"

// Config holds the HTTP server settings. A field that is empty, zero or
// negative takes its value from DefaultConfig. RequestTimeout should be below
// WriteTimeout, or a handler that finishes late cannot write its response, and
// ShutdownTimeout at least RequestTimeout, or shutdown cuts off requests
// still within their timeout.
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
	// after that.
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

// withDefaults returns c with every unset field taken from DefaultConfig.
func (c Config) withDefaults() Config {
	defaults := DefaultConfig()
	if c.ListenAddress == "" {
		c.ListenAddress = defaults.ListenAddress
	}

	c.ReadHeaderTimeout = positiveOr(c.ReadHeaderTimeout, defaults.ReadHeaderTimeout)
	c.ReadTimeout = positiveOr(c.ReadTimeout, defaults.ReadTimeout)
	c.WriteTimeout = positiveOr(c.WriteTimeout, defaults.WriteTimeout)
	c.IdleTimeout = positiveOr(c.IdleTimeout, defaults.IdleTimeout)
	c.RequestTimeout = positiveOr(c.RequestTimeout, defaults.RequestTimeout)
	c.ShutdownTimeout = positiveOr(c.ShutdownTimeout, defaults.ShutdownTimeout)
	c.MaxRequestBodyBytes = positiveOr(c.MaxRequestBodyBytes, defaults.MaxRequestBodyBytes)

	return c
}

// positiveOr returns value if it is positive, and fallback otherwise.
func positiveOr[T time.Duration | int64](value, fallback T) T {
	if value > 0 {
		return value
	}

	return fallback
}
