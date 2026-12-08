package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	defaultPBKDF2Iterations = 310000
	saltBytes               = 16
	derivedKeyBytes         = 32
	minPasswordLength       = 10
	maxPasswordLength       = 128
)

// HashPassword derives a salted PBKDF2-HMAC-SHA256 hash encoded in PHC-like format.
func HashPassword(password string) (string, error) {
	return hashPasswordWithIterations(password, defaultPBKDF2Iterations)
}

func hashPasswordWithIterations(password string, iterations int) (string, error) {
	if len(password) < minPasswordLength {
		return "", fmt.Errorf("password must be at least %d characters", minPasswordLength)
	}
	if len(password) > maxPasswordLength {
		return "", fmt.Errorf("password must not exceed %d characters", maxPasswordLength)
	}

	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	dk, err := pbkdf2.Key(sha256.New, password, salt, iterations, derivedKeyBytes)
	if err != nil {
		return "", fmt.Errorf("derive key: %w", err)
	}

	return fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s",
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword compares a plaintext password against an encoded PBKDF2 hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[1] != "pbkdf2-sha256" {
		return false, errors.New("unsupported password hash format")
	}
	if !strings.HasPrefix(parts[2], "i=") {
		return false, errors.New("missing pbkdf2 iteration count")
	}
	iterations, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iterations < 10000 {
		return false, errors.New("invalid pbkdf2 iteration count")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false, fmt.Errorf("decode salt: %w", err)
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode hash: %w", err)
	}

	actual, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false, fmt.Errorf("derive key: %w", err)
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}
