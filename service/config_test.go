package service_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/service"
)

func TestConfigDefaults(t *testing.T) {
	set := service.Config{MaxDataBytes: 1, MaxConcurrentKeyGenerations: 2}

	tests := []struct {
		name   string
		config service.Config
		want   service.Config
	}{
		{"zero fields take the defaults", service.Config{}, service.DefaultConfig()},
		{
			"negative fields take the defaults",
			service.Config{MaxDataBytes: -1, MaxConcurrentKeyGenerations: -1},
			service.DefaultConfig(),
		},
		{"set fields are kept", set, set},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, service.WithDefaults(tt.config))
		})
	}
}
