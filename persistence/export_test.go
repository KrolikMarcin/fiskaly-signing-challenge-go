package persistence

import (
	"context"

	"github.com/google/uuid"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/domain"
)

// SignatureLog returns a copy of the device's signature log, in counter order.
func (r *InMemoryDeviceRepository) SignatureLog(id uuid.UUID) []domain.Signature {
	entry, err := r.lookup(id)
	if err != nil {
		return nil
	}

	if err := entry.acquire(context.Background()); err != nil {
		return nil
	}
	defer entry.release()

	log := make([]domain.Signature, 0, len(entry.signatures))
	for _, stored := range entry.signatures {
		log = append(log, domain.Signature{Value: []byte(stored.signature), SignedData: stored.signedData})
	}

	return log
}
