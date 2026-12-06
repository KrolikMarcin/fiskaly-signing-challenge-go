package service

import "runtime"

// Config holds the limits of the device use cases. A field that is zero or
// negative takes its value from DefaultConfig.
type Config struct {
	// MaxDataBytes is the maximum size of the data to be signed. Every signed
	// payload is kept in the device's signature log.
	MaxDataBytes int
	// MaxConcurrentKeyGenerations is how many key pairs may be generated at
	// once; further create requests wait for a free slot.
	MaxConcurrentKeyGenerations int
}

// DefaultConfig returns the limits the service runs with.
func DefaultConfig() Config {
	return Config{
		MaxDataBytes:                64 << 10,
		MaxConcurrentKeyGenerations: runtime.NumCPU(),
	}
}

// withDefaults returns c with every unset field taken from DefaultConfig.
func (c Config) withDefaults() Config {
	defaults := DefaultConfig()
	if c.MaxDataBytes <= 0 {
		c.MaxDataBytes = defaults.MaxDataBytes
	}

	if c.MaxConcurrentKeyGenerations <= 0 {
		c.MaxConcurrentKeyGenerations = defaults.MaxConcurrentKeyGenerations
	}

	return c
}
