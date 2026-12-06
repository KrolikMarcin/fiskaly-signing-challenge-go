package api_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/api"
)

func TestConfigDefaults(t *testing.T) {
	set := api.Config{
		ListenAddress:       ":9090",
		ReadHeaderTimeout:   time.Second,
		ReadTimeout:         2 * time.Second,
		WriteTimeout:        3 * time.Second,
		IdleTimeout:         4 * time.Second,
		RequestTimeout:      5 * time.Second,
		ShutdownTimeout:     6 * time.Second,
		MaxRequestBodyBytes: 7,
	}
	negative := api.Config{
		ReadHeaderTimeout:   -1,
		ReadTimeout:         -1,
		WriteTimeout:        -1,
		IdleTimeout:         -1,
		RequestTimeout:      -1,
		ShutdownTimeout:     -1,
		MaxRequestBodyBytes: -1,
	}

	tests := []struct {
		name   string
		config api.Config
		want   api.Config
	}{
		{"zero fields take the defaults", api.Config{}, api.DefaultConfig()},
		{"negative fields take the defaults", negative, api.DefaultConfig()},
		{"set fields are kept", set, set},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, api.WithDefaults(tt.config))
		})
	}
}
