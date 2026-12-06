package crypto_test

import (
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/fiskaly/coding-challenges/signing-service-challenge/crypto"
)

type keyFactory interface {
	Generate() (crypto.Signer, []byte, error)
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

func TestSignAndVerify(t *testing.T) {
	factories := map[string]keyFactory{
		"RSA": crypto.RSAKeyFactory{Bits: 1024},
		"ECC": crypto.ECCKeyFactory{},
	}

	for name, factory := range factories {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			signer, publicKeyPEM, err := factory.Generate()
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

func TestParsePublicKeyPEMRejectsGarbage(t *testing.T) {
	_, err := crypto.ParsePublicKeyPEM([]byte("not a pem"))
	assert.Error(t, err)
}
