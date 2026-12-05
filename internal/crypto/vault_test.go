package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestVaultEncryptDecryptHexKey(t *testing.T) {
	// 64-char hex key (32 raw bytes)
	hexKey := strings.Repeat("ab", 32)
	v, err := NewVault(hexKey)
	if err != nil {
		t.Fatalf("NewVault(hexKey) failed: %v", err)
	}

	plaintext := []byte("sk-live-super-secret-stripe-key-12345")
	aad := []byte("stripe")

	ct, nonce, err := v.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Fatalf("expected nonce size %d, got %d", NonceSize, len(nonce))
	}
	if bytes.Equal(ct, plaintext) {
		t.Fatal("ciphertext must not equal plaintext")
	}

	got, err := v.Decrypt(ct, nonce, aad)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted mismatch: got %q, want %q", got, plaintext)
	}
}

func TestVaultEncryptDecryptPassphraseWithSalt(t *testing.T) {
	salt, err := GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt failed: %v", err)
	}

	v1, err := NewVaultWithSalt("correct-horse-battery-staple-master-key", salt)
	if err != nil {
		t.Fatalf("NewVaultWithSalt failed: %v", err)
	}

	plaintext := []byte("sk-proj-openai-secret")
	aad := []byte("openai")

	ct, nonce, err := v1.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Re-derive with same passphrase & salt must decrypt cleanly
	v2, err := NewVaultWithSalt("correct-horse-battery-staple-master-key", salt)
	if err != nil {
		t.Fatalf("second NewVaultWithSalt failed: %v", err)
	}
	got, err := v2.Decrypt(ct, nonce, aad)
	if err != nil {
		t.Fatalf("Decrypt with re-derived vault failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}

	// Different salt must fail decryption
	otherSalt, _ := GenerateSalt()
	vOther, err := NewVaultWithSalt("correct-horse-battery-staple-master-key", otherSalt)
	if err != nil {
		t.Fatalf("NewVaultWithSalt(otherSalt) failed: %v", err)
	}
	if _, err := vOther.Decrypt(ct, nonce, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with different salt, got %v", err)
	}
}

func TestVaultUniqueNoncesPerEncryption(t *testing.T) {
	v, err := NewVault(strings.Repeat("1f", 32))
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	plaintext := []byte("identical-api-key")
	aad := []byte("github")

	ct1, nonce1, err := v.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("first Encrypt failed: %v", err)
	}
	ct2, nonce2, err := v.Encrypt(plaintext, aad)
	if err != nil {
		t.Fatalf("second Encrypt failed: %v", err)
	}

	if bytes.Equal(nonce1, nonce2) {
		t.Fatal("expected unique random 12-byte nonce per encryption")
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected distinct ciphertexts for identical plaintexts")
	}
}

func TestVaultTamperAndAADRejection(t *testing.T) {
	v, err := NewVault(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}

	ct, nonce, err := v.Encrypt([]byte("secret-value"), []byte("stripe"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Wrong AAD (e.g., row swapped between services)
	if _, err := v.Decrypt(ct, nonce, []byte("openai")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong AAD, got %v", err)
	}

	// Tampered ciphertext bit
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	if _, err := v.Decrypt(tampered, nonce, []byte("stripe")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for tampered ciphertext, got %v", err)
	}

	// Wrong nonce length must not panic
	if _, err := v.Decrypt(ct, []byte("short"), []byte("stripe")); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce for bad nonce length, got %v", err)
	}

	// Empty master key rejected
	if _, err := NewVault(""); !errors.Is(err, ErrEmptyMasterKey) {
		t.Fatalf("expected ErrEmptyMasterKey, got %v", err)
	}
}

func TestGenerateAndHashAgentToken(t *testing.T) {
	raw1, hash1, prefix1, err := GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken failed: %v", err)
	}
	raw2, hash2, _, err := GenerateAgentToken()
	if err != nil {
		t.Fatalf("second GenerateAgentToken failed: %v", err)
	}

	if !strings.HasPrefix(raw1, AgentTokenPrefix) {
		t.Fatalf("token %q missing prefix %q", raw1, AgentTokenPrefix)
	}
	if !IsValidAgentTokenFormat(raw1) {
		t.Fatalf("expected generated token %q to pass format validation", raw1)
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatal("generated tokens and hashes must be unique")
	}
	if HashToken(raw1) != hash1 {
		t.Fatal("HashToken did not match returned tokenHash")
	}
	if len(hash1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex hash, got len %d", len(hash1))
	}
	if _, err := hex.DecodeString(hash1); err != nil {
		t.Fatalf("token hash is not valid hex: %v", err)
	}
	if !strings.HasPrefix(raw1, prefix1) || len(prefix1) >= len(raw1) {
		t.Fatalf("invalid token prefix %q for token %q", prefix1, raw1)
	}
	if IsValidAgentTokenFormat("veyl_ag_nothex") || IsValidAgentTokenFormat("wrong_prefix") {
		t.Fatal("malformed tokens must fail format validation")
	}
}

func TestZeroBytes(t *testing.T) {
	buf := []byte("sensitive-upstream-key")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte at index %d was not zeroed: %d", i, b)
		}
	}
}
