package awg

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

const KeySize = 32

// Key represents a 32-byte Curve25519 key (private or public).
type Key [KeySize]byte

// GeneratePrivateKey generates a clamped Curve25519 private key suitable for AmneziaWG/WireGuard.
func GeneratePrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return Key{}, fmt.Errorf("generate private key: %w", err)
	}
	// RFC 7748 clamping.
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	return k, nil
}

// PublicKey derives the Curve25519 public key from a private key.
func (k Key) PublicKey() Key {
	var pub Key
	curve25519.ScalarBaseMult((*[KeySize]byte)(&pub), (*[KeySize]byte)(&k))
	return pub
}

// IsZero reports whether the key is all zeros.
func (k Key) IsZero() bool {
	var acc byte
	for _, b := range k {
		acc |= b
	}
	return acc == 0
}

// Base64 returns standard base64 encoding.
func (k Key) Base64() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// Hex returns lowercase hex encoding (used by WireGuard/AmneziaWG UAPI).
func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

// Zero overwrites the key bytes in memory.
func (k *Key) Zero() {
	for i := range k {
		k[i] = 0
	}
}

// ParseKeyBase64 decodes a base64-encoded 32-byte key.
func ParseKeyBase64(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("decode base64 key: %w", err)
	}
	if len(b) != KeySize {
		return Key{}, fmt.Errorf("invalid key length %d, want %d", len(b), KeySize)
	}
	var k Key
	copy(k[:], b)
	return k, nil
}

// ParseKeyHex decodes a hex-encoded 32-byte key.
func ParseKeyHex(s string) (Key, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return Key{}, fmt.Errorf("decode hex key: %w", err)
	}
	if len(b) != KeySize {
		return Key{}, fmt.Errorf("invalid key length %d, want %d", len(b), KeySize)
	}
	var k Key
	copy(k[:], b)
	return k, nil
}
