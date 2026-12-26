package pki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	backupFormatVersion = "wiretire-ca-backup-v1"
	minPassphraseLen    = 8

	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32
)

type encryptedCABackup struct {
	Format     string    `json:"format"`
	NetworkID  string    `json:"network_id"`
	CreatedAt  time.Time `json:"created_at"`
	KDF        string    `json:"kdf"`
	KDFTime    uint32    `json:"kdf_time"`
	KDFMemory  uint32    `json:"kdf_memory_kib"`
	KDFThreads uint8     `json:"kdf_threads"`
	SaltB64    string    `json:"salt_b64"`
	NonceB64   string    `json:"nonce_b64"`
	CertPEM    string    `json:"cert_pem"`
	CipherB64  string    `json:"ciphertext_b64"`
}

// ExportEncryptedCA encrypts the administrative CA private key using Argon2id + AES-256-GCM.
// The resulting backup contains NO plaintext private key and can be stored offline for owner recovery.
func ExportEncryptedCA(ca *CA, passphrase string, now time.Time) ([]byte, error) {
	if ca == nil {
		return nil, errors.New("nil CA")
	}
	if len(passphrase) < minPassphraseLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassphraseLen)
	}
	keyPEM, err := MarshalPrivateKeyPEM(ca.Key)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	symKey := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	aad := []byte(backupFormatVersion + ":" + ca.NetworkID)
	ciphertext := gcm.Seal(nil, nonce, keyPEM, aad)

	env := encryptedCABackup{
		Format:     backupFormatVersion,
		NetworkID:  ca.NetworkID,
		CreatedAt:  now.UTC(),
		KDF:        "argon2id",
		KDFTime:    argonTime,
		KDFMemory:  argonMemory,
		KDFThreads: argonThreads,
		SaltB64:    base64.StdEncoding.EncodeToString(salt),
		NonceB64:   base64.StdEncoding.EncodeToString(nonce),
		CertPEM:    string(ca.CertPEM),
		CipherB64:  base64.StdEncoding.EncodeToString(ciphertext),
	}
	return json.MarshalIndent(env, "", "  ")
}

// ImportEncryptedCA decrypts an offline CA backup and verifies key-certificate binding.
func ImportEncryptedCA(raw []byte, passphrase string) (*CA, error) {
	var env encryptedCABackup
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode encrypted backup: %w", err)
	}
	if env.Format != backupFormatVersion {
		return nil, fmt.Errorf("unsupported backup format %q", env.Format)
	}
	if env.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported backup KDF %q", env.KDF)
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.CipherB64)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	symKey := argon2.IDKey([]byte(passphrase), salt, env.KDFTime, env.KDFMemory, env.KDFThreads, argonKeyLen)
	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte(backupFormatVersion + ":" + env.NetworkID)
	keyPEM, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("failed to decrypt CA backup (wrong passphrase or corrupted file)")
	}
	ca, err := LoadCA([]byte(env.CertPEM), keyPEM)
	if err != nil {
		return nil, err
	}
	if ca.NetworkID != env.NetworkID {
		return nil, fmt.Errorf("CA network_id %q does not match backup envelope %q", ca.NetworkID, env.NetworkID)
	}
	return ca, nil
}
