// The signing service serves the signature device REST API on :8080.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/api"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/persistence"
	"github.com/fiskaly/coding-challenges/signing-service-challenge/service"
)

func main() {
	config := defaultConfig()
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: config.LogLevel}))

	if err := run(config, logger); err != nil {
		logger.Error("server stopped with error", "error", err)
		os.Exit(1)
	}

	logger.Info("server stopped")
}

// run wires the key factories, repository, service and HTTP server, and
// serves until SIGINT or SIGTERM; a second signal exits at once.
func run(config config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// After the first signal, restore default handling: a second signal stops
	// the process at once.
	context.AfterFunc(ctx, stop)

	// Supported algorithms and their key factories.
	keyFactories := map[domain.Algorithm]service.KeyFactory{
		"RSA": service.Factory(crypto.RSAKeyFactory{Bits: config.RSAKeyBits}.Generate),
		"ECC": service.Factory(crypto.ECCKeyFactory{}.Generate),
	}
	devices := service.New(persistence.NewInMemoryDeviceRepository(), keyFactories, config.Devices)

	server := api.NewServer(config.Server, devices, logger)

	return server.Run(ctx)
}
