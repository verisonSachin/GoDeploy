package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrInvalidTOTP = errors.New("invalid TOTP code")

const (
	totpDigits = 6
	totpPeriod = 30
)

func GenerateTOTPSecret() (string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret), nil
}

func TotpCode(secret string, at time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return "", ErrInvalidTOTP
	}
	counter := uint64(at.Unix() / totpPeriod)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	binaryCode := (uint32(digest[offset])&0x7f)<<24 |
		(uint32(digest[offset+1])&0xff)<<16 |
		(uint32(digest[offset+2])&0xff)<<8 |
		uint32(digest[offset+3])&0xff
	code := binaryCode % 1000000
	return fmt.Sprintf("%06d", code), nil
}

func GenerateRecoveryCodes(count int) ([]string, []string, error) {
	if count < 1 || count > 20 {
		return nil, nil, fmt.Errorf("recovery code count must be between 1 and 20")
	}
	codes := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		b := make([]byte, 12)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
		code := strings.ToUpper(hex.EncodeToString(b[:6]))
		code = code[:4] + "-" + code[4:]
		hash := sha1.Sum([]byte(code))
		codes = append(codes, code)
		hashes = append(hashes, hex.EncodeToString(hash[:]))
	}
	return codes, hashes, nil
}

func VerifyRecoveryCode(code string, hashes []string) bool {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	candidate := sha1.Sum([]byte(normalized))
	candidateHex := hex.EncodeToString(candidate[:])
	matched := 0
	for _, hash := range hashes {
		matched |= subtle.ConstantTimeCompare([]byte(candidateHex), []byte(strings.TrimSpace(hash)))
	}
	return matched == 1
}

func VerifyTOTP(secret, code string, at time.Time, lastUsedWindow *int64) (bool, error) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false, ErrInvalidTOTP
	}
	if _, err := strconv.Atoi(code); err != nil {
		return false, ErrInvalidTOTP
	}
	window := at.Unix() / totpPeriod
	for _, delta := range []int64{-1, 0, 1} {
		candidateWindow := window + delta
		candidateTime := time.Unix(candidateWindow*totpPeriod, 0).UTC()
		candidate, err := TotpCode(secret, candidateTime)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			if lastUsedWindow != nil && candidateWindow <= *lastUsedWindow {
				return false, ErrInvalidTOTP
			}
			return true, nil
		}
	}
	return false, ErrInvalidTOTP
}
