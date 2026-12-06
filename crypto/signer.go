package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
)

// Signer defines a contract for different types of signing implementations.
// Implementations must be safe for concurrent use.
type Signer interface {
	Sign(dataToBeSigned []byte) ([]byte, error)
}

// RSASigner signs with RSA PKCS#1 v1.5 over a SHA-256 digest.
type RSASigner struct {
	key *rsa.PrivateKey
}

// NewRSASigner creates an RSASigner for the given private key.
func NewRSASigner(key *rsa.PrivateKey) RSASigner {
	return RSASigner{key: key}
}

// Sign signs the SHA-256 digest of data.
func (s RSASigner) Sign(data []byte) ([]byte, error) {
	digest := sha256.Sum256(data)
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.key, stdcrypto.SHA256, digest[:])
	if err != nil {
		return nil, fmt.Errorf("rsa sign: %w", err)
	}
	return signature, nil
}

// ECDSASigner signs with ECDSA over a SHA-384 digest (matching the P-384 curve)
// and returns an ASN.1 DER-encoded signature.
type ECDSASigner struct {
	key *ecdsa.PrivateKey
}

// NewECDSASigner creates an ECDSASigner for the given private key.
func NewECDSASigner(key *ecdsa.PrivateKey) ECDSASigner {
	return ECDSASigner{key: key}
}

// Sign signs the SHA-384 digest of data.
func (s ECDSASigner) Sign(data []byte) ([]byte, error) {
	digest := sha512.Sum384(data)
	signature, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}
	return signature, nil
}

// ErrInvalidSignature is returned by Verify when a signature does not match.
var ErrInvalidSignature = errors.New("invalid signature")

// Verify checks signature over data against a PEM-encoded PKIX public key,
// using the scheme of the matching Signer.
func Verify(publicKeyPEM, data, signature []byte) error {
	publicKey, err := ParsePublicKeyPEM(publicKeyPEM)
	if err != nil {
		return err
	}

	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(data)
		if err := rsa.VerifyPKCS1v15(key, stdcrypto.SHA256, digest[:], signature); err != nil {
			return ErrInvalidSignature
		}
		return nil
	case *ecdsa.PublicKey:
		digest := sha512.Sum384(data)
		if !ecdsa.VerifyASN1(key, digest[:], signature) {
			return ErrInvalidSignature
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", publicKey)
	}
}
