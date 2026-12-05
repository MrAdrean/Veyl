package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// AgentTokenPrefix is the required prefix for all Veyl agent bearer tokens.
	AgentTokenPrefix = "veyl_ag_"

	// AgentTokenRandomBytes is the entropy size (256 bits) for generated agent tokens.
	AgentTokenRandomBytes = 32

	// NonceSize is the standard 96-bit (12-byte) AES-GCM nonce size.
	NonceSize = 12

	// SaltSize is the byte length of the random Argon2id KDF salt.
	SaltSize = 16

	// AES256KeySize is the required 32-byte key length for AES-256.
	AES256KeySize = 32

	// Argon2id parameters (OWASP recommended baseline for interactive/server KDF).
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
)

var (
	// defaultKDFSalt is a domain-separated fallback salt used when NewVault is called
	// without an explicit per-database salt. Production deployments should use
	// NewVaultWithSalt with a random salt persisted in SQLite.
	defaultKDFSalt = []byte("veyl-vault-argon2id-kdf-v1")

	ErrEmptyMasterKey  = errors.New("master key must not be empty")
	ErrInvalidNonce    = errors.New("invalid nonce length: expected 12 bytes")
	ErrDecryptFailed   = errors.New("decryption failed: invalid ciphertext, nonce, key, or AAD")
	ErrInvalidSalt     = errors.New("salt must be at least 16 bytes")
	ErrInvalidTokenFmt = errors.New("invalid agent token format")
)

// Vault provides authenticated encryption (AES-256-GCM) for upstream API secrets.
type Vault struct {
	aead cipher.AEAD
}

// NewVault constructs a Vault from masterKey using the default domain-separated salt
// if masterKey is a passphrase, or directly if masterKey is a 64-character hex string.
func NewVault(masterKey string) (*Vault, error) {
	return NewVaultWithSalt(masterKey, defaultKDFSalt)
}

// NewVaultWithSalt constructs a Vault from masterKey.
// If masterKey is a valid 64-character hex string, those 32 raw bytes are used directly
// as the AES-256 key. Otherwise, a 32-byte key is derived with Argon2id using salt.
func NewVaultWithSalt(masterKey string, salt []byte) (*Vault, error) {
	key, err := DeriveMasterKey(masterKey, salt)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	if aead.NonceSize() != NonceSize {
		return nil, fmt.Errorf("unexpected GCM nonce size: got %d, want %d", aead.NonceSize(), NonceSize)
	}

	return &Vault{aead: aead}, nil
}

// DeriveMasterKey returns a 32-byte AES-256 key from masterKey.
// A 64-character hex string is decoded directly; any other non-empty string
// is stretched via Argon2id with the provided salt.
func DeriveMasterKey(masterKey string, salt []byte) ([]byte, error) {
	if masterKey == "" {
		return nil, ErrEmptyMasterKey
	}

	if len(masterKey) == AES256KeySize*2 {
		if raw, err := hex.DecodeString(masterKey); err == nil && len(raw) == AES256KeySize {
			return raw, nil
		}
	}

	if len(salt) < SaltSize {
		return nil, ErrInvalidSalt
	}

	return argon2.IDKey([]byte(masterKey), salt, argonTime, argonMemory, argonThreads, AES256KeySize), nil
}

// Encrypt encrypts plaintext with AES-256-GCM using a fresh cryptographically random
// 12-byte nonce and optional Additional Authenticated Data (AAD, e.g., service name).
func (v *Vault) Encrypt(plaintext, aad []byte) (ciphertext []byte, nonce []byte, err error) {
	nonce = make([]byte, NonceSize)
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext = v.aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Decrypt verifies and decrypts AES-256-GCM ciphertext using nonce and aad.
func (v *Vault) Decrypt(ciphertext, nonce, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonce
	}

	plaintext, err := v.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

// GenerateSalt creates a cryptographically random 16-byte KDF salt.
func GenerateSalt() ([]byte, error) {
	salt := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	return salt, nil
}

// GenerateID creates a cryptographically random 16-byte (32 hex char) entity ID.
func GenerateID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateAgentToken generates a 32-byte cryptographically random agent token
// prefixed with "veyl_ag_", along with its SHA-256 hex hash and a safe display prefix.
// Only tokenHash should ever be persisted in the database; rawToken is returned once.
func GenerateAgentToken() (rawToken string, tokenHash string, tokenPrefix string, err error) {
	buf := make([]byte, AgentTokenRandomBytes)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", fmt.Errorf("generate agent token: %w", err)
	}
	defer ZeroBytes(buf)

	rawToken = AgentTokenPrefix + hex.EncodeToString(buf)
	tokenHash = HashToken(rawToken)
	tokenPrefix = rawToken[:len(AgentTokenPrefix)+8]
	return rawToken, tokenHash, tokenPrefix, nil
}

// HashToken computes the lowercase hex-encoded SHA-256 hash of a raw token.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// IsValidAgentTokenFormat checks that a token starts with "veyl_ag_" and has
// the exact expected length of a 32-byte hex-encoded token.
func IsValidAgentTokenFormat(token string) bool {
	if !strings.HasPrefix(token, AgentTokenPrefix) {
		return false
	}
	body := strings.TrimPrefix(token, AgentTokenPrefix)
	if len(body) != AgentTokenRandomBytes*2 {
		return false
	}
	_, err := hex.DecodeString(body)
	return err == nil
}

// ConstantTimeEqual compares two strings in constant time to prevent timing side-channels.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ZeroBytes overwrites a byte slice with zeros to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
