package main

import (
	"log/slog"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/api"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/service"
)

// config holds the service settings.
type config struct {
	Server api.Config
	// Devices holds the limits of the device use cases.
	Devices service.Config
	// RSAKeyBits is the size of generated RSA keys. Zero means
	// crypto.DefaultRSAKeyBits; sizes below crypto.MinRSAKeyBits are rejected
	// when a key is generated. NIST SP 800-131A requires at least 2048 bits
	// for signatures.
	RSAKeyBits int
	// LogLevel is the minimum level that is logged. Zero is slog.LevelInfo.
	LogLevel slog.Level
}

// defaultConfig returns the settings the service runs with.
func defaultConfig() config {
	return config{
		Server:     api.DefaultConfig(),
		Devices:    service.DefaultConfig(),
		RSAKeyBits: crypto.DefaultRSAKeyBits,
		LogLevel:   slog.LevelInfo,
	}
}
