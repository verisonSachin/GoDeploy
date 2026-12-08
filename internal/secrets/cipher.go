package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Envelope stores AES-256-GCM encrypted secret material with a wrapped DEK and KEK version.
type Envelope struct {
	KeyVersion   int    `json:"key_version"`
	DEKNonce     string `json:"dek_nonce"`
	EncryptedDEK string `json:"encrypted_dek"`
	DataNonce    string `json:"data_nonce"`
	Ciphertext   string `json:"ciphertext"`
}

// KeyRing manages versioned 256-bit Key Encryption Keys (KEKs) for envelope encryption and rotation.
type KeyRing struct {
	activeVersion int
	keys          map[int][]byte
}

// NewKeyRing creates a KeyRing with a single active KEK decoded from a 64-char hex string.
func NewKeyRing(activeVersion int, hexKey string) (*KeyRing, error) {
	if activeVersion <= 0 {
		return nil, errors.New("key version must be positive")
	}
	raw, err := decodeHexKey(hexKey)
	if err != nil {
		return nil, err
	}
	return &KeyRing{
		activeVersion: activeVersion,
		keys: map[int][]byte{
			activeVersion: raw,
		},
	}, nil
}

// AddKey registers an additional KEK version (used during key rotation).
func (kr *KeyRing) AddKey(version int, hexKey string, setActive bool) error {
	if version <= 0 {
		return errors.New("key version must be positive")
	}
	raw, err := decodeHexKey(hexKey)
	if err != nil {
		return err
	}
	kr.keys[version] = raw
	if setActive {
		kr.activeVersion = version
	}
	return nil
}

// Encrypt generates a fresh random DEK, encrypts plaintext, and wraps the DEK using the active KEK.
func (kr *KeyRing) Encrypt(plaintext []byte) (Envelope, error) {
	kek, ok := kr.keys[kr.activeVersion]
	if !ok {
		return Envelope{}, fmt.Errorf("active key version %d not configured", kr.activeVersion)
	}

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return Envelope{}, fmt.Errorf("generate dek: %w", err)
	}

	dataNonce, ciphertext, err := sealGCM(dek, plaintext)
	if err != nil {
		return Envelope{}, fmt.Errorf("encrypt plaintext: %w", err)
	}
	dekNonce, encryptedDEK, err := sealGCM(kek, dek)
	if err != nil {
		return Envelope{}, fmt.Errorf("wrap dek: %w", err)
	}

	return Envelope{
		KeyVersion:   kr.activeVersion,
		DEKNonce:     base64.StdEncoding.EncodeToString(dekNonce),
		EncryptedDEK: base64.StdEncoding.EncodeToString(encryptedDEK),
		DataNonce:    base64.StdEncoding.EncodeToString(dataNonce),
		Ciphertext:   base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// Decrypt unwraps the DEK using the envelope's KeyVersion and decrypts the ciphertext.
func (kr *KeyRing) Decrypt(env Envelope) ([]byte, error) {
	kek, ok := kr.keys[env.KeyVersion]
	if !ok {
		return nil, fmt.Errorf("unknown key version %d", env.KeyVersion)
	}
	dekNonce, err := base64.StdEncoding.DecodeString(env.DEKNonce)
	if err != nil {
		return nil, fmt.Errorf("decode dek nonce: %w", err)
	}
	encryptedDEK, err := base64.StdEncoding.DecodeString(env.EncryptedDEK)
	if err != nil {
		return nil, fmt.Errorf("decode encrypted dek: %w", err)
	}
	dataNonce, err := base64.StdEncoding.DecodeString(env.DataNonce)
	if err != nil {
		return nil, fmt.Errorf("decode data nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	dek, err := openGCM(kek, dekNonce, encryptedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap dek: %w", err)
	}
	plaintext, err := openGCM(dek, dataNonce, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt plaintext: %w", err)
	}
	return plaintext, nil
}

// Rewrap decrypts the DEK with the envelope's current KEK version and re-wraps it with the active KEK.
func (kr *KeyRing) Rewrap(env Envelope) (Envelope, error) {
	if env.KeyVersion == kr.activeVersion {
		return env, nil
	}
	oldKEK, ok := kr.keys[env.KeyVersion]
	if !ok {
		return Envelope{}, fmt.Errorf("unknown key version %d", env.KeyVersion)
	}
	newKEK, ok := kr.keys[kr.activeVersion]
	if !ok {
		return Envelope{}, fmt.Errorf("active key version %d not configured", kr.activeVersion)
	}
	dekNonce, err := base64.StdEncoding.DecodeString(env.DEKNonce)
	if err != nil {
		return Envelope{}, fmt.Errorf("decode dek nonce: %w", err)
	}
	encryptedDEK, err := base64.StdEncoding.DecodeString(env.EncryptedDEK)
	if err != nil {
		return Envelope{}, fmt.Errorf("decode encrypted dek: %w", err)
	}
	dek, err := openGCM(oldKEK, dekNonce, encryptedDEK)
	if err != nil {
		return Envelope{}, fmt.Errorf("unwrap dek: %w", err)
	}
	newNonce, newWrapped, err := sealGCM(newKEK, dek)
	if err != nil {
		return Envelope{}, fmt.Errorf("rewrap dek: %w", err)
	}
	env.KeyVersion = kr.activeVersion
	env.DEKNonce = base64.StdEncoding.EncodeToString(newNonce)
	env.EncryptedDEK = base64.StdEncoding.EncodeToString(newWrapped)
	return env, nil
}

func decodeHexKey(hexKey string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return nil, fmt.Errorf("invalid hex key: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("expected 32-byte (64 hex chars) key, got %d bytes", len(raw))
	}
	return raw, nil
}

func sealGCM(key, plaintext []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, nil), nil
}

func openGCM(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}
