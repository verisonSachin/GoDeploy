package secrets

import (
	"bytes"
	"testing"
)

func TestEnvelopeEncryptionAndRotation(t *testing.T) {
	key1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	key2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	kr, err := NewKeyRing(1, key1)
	if err != nil {
		t.Fatalf("failed to create keyring: %v", err)
	}

	secret := []byte("ghp_example_registry_token_12345")
	env, err := kr.Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if env.KeyVersion != 1 {
		t.Fatalf("expected key version 1, got %d", env.KeyVersion)
	}

	got, err := kr.Decrypt(env)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("decrypted mismatch: got %q", got)
	}

	if err := kr.AddKey(2, key2, true); err != nil {
		t.Fatalf("add rotated key failed: %v", err)
	}

	rewrapped, err := kr.Rewrap(env)
	if err != nil {
		t.Fatalf("rewrap failed: %v", err)
	}
	if rewrapped.KeyVersion != 2 {
		t.Fatalf("expected key version 2 after rewrap, got %d", rewrapped.KeyVersion)
	}

	gotAfterRotate, err := kr.Decrypt(rewrapped)
	if err != nil {
		t.Fatalf("decrypt after rotate failed: %v", err)
	}
	if !bytes.Equal(gotAfterRotate, secret) {
		t.Fatalf("decrypted mismatch after rotation")
	}
}
