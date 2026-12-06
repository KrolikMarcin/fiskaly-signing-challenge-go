package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

const publicKeyPEMType = "PUBLIC KEY"

// RSAKeyFactory creates RSA key pairs and their signers.
type RSAKeyFactory struct {
	// Bits is the key size; zero means DefaultRSAKeyBits.
	Bits int
}

// Generate creates a new RSA key pair and returns a signer for it together
// with the PEM-encoded public key.
func (f RSAKeyFactory) Generate() (Signer, []byte, error) {
	keyPair, err := (&RSAGenerator{Bits: f.Bits}).Generate()
	if err != nil {
		return nil, nil, fmt.Errorf("generate rsa key: %w", err)
	}
	publicKeyPEM, err := encodePublicKeyPEM(keyPair.Public)
	if err != nil {
		return nil, nil, err
	}
	return NewRSASigner(keyPair.Private), publicKeyPEM, nil
}

// ECCKeyFactory creates ECC (P-384) key pairs and their signers.
type ECCKeyFactory struct{}

// Generate creates a new ECC key pair and returns a signer for it together
// with the PEM-encoded public key.
func (ECCKeyFactory) Generate() (Signer, []byte, error) {
	keyPair, err := (&ECCGenerator{}).Generate()
	if err != nil {
		return nil, nil, fmt.Errorf("generate ecc key: %w", err)
	}
	publicKeyPEM, err := encodePublicKeyPEM(keyPair.Public)
	if err != nil {
		return nil, nil, err
	}
	return NewECDSASigner(keyPair.Private), publicKeyPEM, nil
}

// encodePublicKeyPEM encodes a public key as a standard PKIX "PUBLIC KEY" PEM
// block, which any client (for example openssl) can parse.
func encodePublicKeyPEM(publicKey any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: der}), nil
}

// ParsePublicKeyPEM decodes a PKIX "PUBLIC KEY" PEM block.
func ParsePublicKeyPEM(publicKeyPEM []byte) (any, error) {
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil || block.Type != publicKeyPEMType {
		return nil, errors.New("invalid public key PEM")
	}
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	return publicKey, nil
}
