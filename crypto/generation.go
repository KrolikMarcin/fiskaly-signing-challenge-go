package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

// DefaultRSAKeyBits is the RSA key size used when none is configured.
const DefaultRSAKeyBits = 2048

// MinRSAKeyBits is the smallest RSA key size Generate accepts.
const MinRSAKeyBits = 1024

// RSAGenerator generates a RSA key pair.
type RSAGenerator struct {
	// Bits is the key size; zero means DefaultRSAKeyBits. Sizes below
	// MinRSAKeyBits are rejected.
	Bits int
}

// Generate generates a new RSAKeyPair.
func (g *RSAGenerator) Generate() (*RSAKeyPair, error) {
	bits := g.Bits
	if bits == 0 {
		bits = DefaultRSAKeyBits
	}

	if bits < MinRSAKeyBits {
		return nil, fmt.Errorf("rsa key size %d is below the minimum of %d bits", bits, MinRSAKeyBits)
	}

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}

	return &RSAKeyPair{
		Public:  &key.PublicKey,
		Private: key,
	}, nil
}

// ECCGenerator generates an ECC key pair.
type ECCGenerator struct{}

// Generate generates a new ECCKeyPair.
func (g *ECCGenerator) Generate() (*ECCKeyPair, error) {
	// Security has been ignored for the sake of simplicity.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return &ECCKeyPair{
		Public:  &key.PublicKey,
		Private: key,
	}, nil
}
