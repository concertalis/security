package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
)

type keyGroup uint8

const (
	groupHMAC keyGroup = iota + 1
	groupPublicKey
)

func classifyAlgorithm(algorithm Algorithm) (keyGroup, bool) {
	switch algorithm {
	case HS256, HS384, HS512:
		return groupHMAC, true
	case RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA:
		return groupPublicKey, true
	default:
		return 0, false
	}
}

func validateKeyMaterial(key Key) error {
	switch key.Algorithm {
	case HS256, HS384, HS512:
		material, ok := key.Material.([]byte)
		if !ok || len(material) < hmacMinimumLength(key.Algorithm) {
			return fmt.Errorf("%w: HMAC keys must be []byte of at least %d bytes", ErrInvalidKey, hmacMinimumLength(key.Algorithm))
		}
	case RS256, RS384, RS512, PS256, PS384, PS512:
		publicKey, ok := key.Material.(*rsa.PublicKey)
		if !ok || publicKey == nil || publicKey.N == nil || publicKey.E <= 0 {
			return fmt.Errorf("%w: RSA keys must be a non-nil *rsa.PublicKey", ErrInvalidKey)
		}
		if publicKey.N.BitLen() < rsaMinimumBits {
			return fmt.Errorf("%w: RSA keys must be at least %d bits", ErrInvalidKey, rsaMinimumBits)
		}
	case ES256:
		return validateECDSAKey(key.Material, elliptic.P256())
	case ES384:
		return validateECDSAKey(key.Material, elliptic.P384())
	case ES512:
		return validateECDSAKey(key.Material, elliptic.P521())
	case EdDSA:
		publicKey, ok := key.Material.(ed25519.PublicKey)
		if !ok || len(publicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: EdDSA keys must be ed25519.PublicKey", ErrInvalidKey)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, key.Algorithm)
	}
	return nil
}

const rsaMinimumBits = 2048

func hmacMinimumLength(algorithm Algorithm) int {
	switch algorithm {
	case HS256:
		return 32
	case HS384:
		return 48
	case HS512:
		return 64
	default:
		return 0
	}
}

func validateECDSAKey(material any, curve elliptic.Curve) error {
	publicKey, ok := material.(*ecdsa.PublicKey)
	if !ok || publicKey == nil || publicKey.Curve == nil || publicKey.Curve != curve {
		return fmt.Errorf("%w: ECDSA key does not match the algorithm curve", ErrInvalidKey)
	}
	if _, err := publicKey.ECDH(); err != nil {
		return fmt.Errorf("%w: ECDSA key is not a valid point on its curve", ErrInvalidKey)
	}
	return nil
}

func copyKey(key Key) Key {
	copied := Key{Algorithm: key.Algorithm}
	switch material := key.Material.(type) {
	case []byte:
		copied.Material = append([]byte(nil), material...)
	case ed25519.PublicKey:
		copied.Material = append(ed25519.PublicKey(nil), material...)
	case *rsa.PublicKey:
		publicKey := *material
		copied.Material = &publicKey
	case *ecdsa.PublicKey:
		publicKey := *material
		copied.Material = &publicKey
	default:
		copied.Material = material
	}
	return copied
}

// FixedKeySet is an immutable key set keyed by key ID.
type FixedKeySet struct {
	keys map[string]Key
}

// NewFixedKeySet copies and validates keys.
func NewFixedKeySet(keys map[string]Key) (*FixedKeySet, error) {
	copied := make(map[string]Key, len(keys))
	for keyID, key := range keys {
		if keyID == "" {
			return nil, fmt.Errorf("%w: key ID must be non-empty", ErrInvalidKey)
		}
		if _, ok := classifyAlgorithm(key.Algorithm); !ok {
			return nil, fmt.Errorf("key %q: %w", keyID, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, key.Algorithm))
		}
		if err := validateKeyMaterial(key); err != nil {
			return nil, fmt.Errorf("key %q: %w", keyID, err)
		}
		copied[keyID] = copyKey(key)
	}
	return &FixedKeySet{keys: copied}, nil
}

// Key returns the key for keyID or ErrUnknownKeyID.
func (s *FixedKeySet) Key(ctx context.Context, keyID string) (Key, error) {
	if err := ctx.Err(); err != nil {
		return Key{}, err
	}
	key, ok := s.keys[keyID]
	if !ok {
		return Key{}, ErrUnknownKeyID
	}
	return copyKey(key), nil
}
