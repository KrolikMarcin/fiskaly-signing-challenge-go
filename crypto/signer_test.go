package crypto_test

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
)

// signer is what the tests use from RSASigner and ECDSASigner.
type signer interface {
	Sign(data []byte) ([]byte, error)
}

func TestRSAKeyFactoryKeySize(t *testing.T) {
	tests := []struct {
		name     string
		factory  crypto.RSAKeyFactory
		expected int
	}{
		{"defaults to 2048 bits", crypto.RSAKeyFactory{}, 2048},
		{"honours an explicit size", crypto.RSAKeyFactory{Bits: 1024}, 1024},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, publicKeyPEM, err := tt.factory.Generate()
			require.NoError(t, err)
			publicKey, err := crypto.ParsePublicKeyPEM(publicKeyPEM)
			require.NoError(t, err)

			rsaKey, ok := publicKey.(*rsa.PublicKey)
			require.True(t, ok, "got %T", publicKey)
			assert.Equal(t, tt.expected, rsaKey.N.BitLen())
		})
	}
}

func TestRSAKeyFactoryRejectsWeakKeys(t *testing.T) {
	_, _, err := crypto.RSAKeyFactory{Bits: 512}.Generate()

	assert.Error(t, err)
}

// TestSignaturesFollowTheDocumentedScheme verifies with the standard library
// instead of crypto.Verify, so a change to both the signers and Verify is
// caught.
func TestSignaturesFollowTheDocumentedScheme(t *testing.T) {
	data := []byte("0_some transaction_c29tZSBpZA==")

	t.Run("RSA uses PKCS#1 v1.5 with SHA-256", func(t *testing.T) {
		t.Parallel()

		signer, publicKeyPEM, err := crypto.RSAKeyFactory{Bits: 1024}.Generate()
		require.NoError(t, err)
		signature, err := signer.Sign(data)
		require.NoError(t, err)
		publicKey, err := crypto.ParsePublicKeyPEM(publicKeyPEM)
		require.NoError(t, err)

		rsaKey, ok := publicKey.(*rsa.PublicKey)
		require.True(t, ok, "got %T", publicKey)

		digest := sha256.Sum256(data)
		assert.NoError(t, rsa.VerifyPKCS1v15(rsaKey, stdcrypto.SHA256, digest[:], signature))
	})

	t.Run("ECC uses P-384 with SHA-384 and ASN.1 signatures", func(t *testing.T) {
		t.Parallel()

		signer, publicKeyPEM, err := crypto.ECCKeyFactory{}.Generate()
		require.NoError(t, err)
		signature, err := signer.Sign(data)
		require.NoError(t, err)
		publicKey, err := crypto.ParsePublicKeyPEM(publicKeyPEM)
		require.NoError(t, err)

		ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
		require.True(t, ok, "got %T", publicKey)

		assert.Equal(t, elliptic.P384(), ecdsaKey.Curve)

		digest := sha512.Sum384(data)
		assert.True(t, ecdsa.VerifyASN1(ecdsaKey, digest[:], signature))
	})
}

func TestSignAndVerify(t *testing.T) {
	generators := map[string]func() (signer, []byte, error){
		"RSA": func() (signer, []byte, error) { return crypto.RSAKeyFactory{Bits: 1024}.Generate() },
		"ECC": func() (signer, []byte, error) { return crypto.ECCKeyFactory{}.Generate() },
	}

	for name, generate := range generators {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signer, publicKeyPEM, err := generate()
			require.NoError(t, err)

			data := []byte("0_some transaction_c29tZSBpZA==")
			signature, err := signer.Sign(data)
			require.NoError(t, err)

			assert.NoError(t, crypto.Verify(publicKeyPEM, data, signature))
			assert.ErrorIs(t, crypto.Verify(publicKeyPEM, []byte("tampered"), signature), crypto.ErrInvalidSignature)
		})
	}
}

func TestVerifyRejectsSignatureFromAnotherKey(t *testing.T) {
	signer, _, err := crypto.ECCKeyFactory{}.Generate()
	require.NoError(t, err)
	_, otherPublicKeyPEM, err := crypto.ECCKeyFactory{}.Generate()
	require.NoError(t, err)

	data := []byte("data")
	signature, err := signer.Sign(data)
	require.NoError(t, err)

	assert.ErrorIs(t, crypto.Verify(otherPublicKeyPEM, data, signature), crypto.ErrInvalidSignature)
}

func TestVerifyRejectsAnUnsupportedKeyType(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	require.NoError(t, err)

	publicKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	err = crypto.Verify(publicKeyPEM, []byte("data"), []byte("signature"))

	require.Error(t, err)
	assert.NotErrorIs(t, err, crypto.ErrInvalidSignature)
}

func TestParsePublicKeyPEMRejectsGarbage(t *testing.T) {
	tests := map[string][]byte{
		"not a PEM":         []byte("not a pem"),
		"another PEM type":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("der")}),
		"invalid key bytes": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("der")}),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := crypto.ParsePublicKeyPEM(input)
			assert.Error(t, err)
		})
	}
}
