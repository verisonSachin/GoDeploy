package auth

import (
	"testing"
	"time"
)

func TestGenerateAndVerifyTOTP(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate secret failed: %v", err)
	}
	if len(secret) < 32 {
		t.Fatalf("unexpected short TOTP secret: %q", secret)
	}
	at := time.Unix(1_700_000_000, 0).UTC()
	code, err := TotpCode(secret, at)
	if err != nil {
		t.Fatalf("TotpCode failed: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("unexpected TOTP code: %q", code)
	}
	valid, err := VerifyTOTP(secret, code, at, nil)
	if err != nil || !valid {
		t.Fatalf("TOTP verification failed: valid=%v err=%v", valid, err)
	}
}

func TestRecoveryCodesUseHashes(t *testing.T) {
	codes, hashes, err := GenerateRecoveryCodes(5)
	if err != nil {
		t.Fatalf("generate recovery codes failed: %v", err)
	}
	if len(codes) != 5 || len(hashes) != 5 {
		t.Fatalf("unexpected recovery code counts: %d %d", len(codes), len(hashes))
	}
	if !VerifyRecoveryCode(codes[0], hashes) {
		t.Fatal("expected recovery code to verify against stored hashes")
	}
	if VerifyRecoveryCode("not-a-recovery-code", hashes) {
		t.Fatal("unexpected recovery code match")
	}
}

func TestVerifyTOTPRejectsReplayAndMalformedCode(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate secret failed: %v", err)
	}
	at := time.Unix(1_700_000_000, 0).UTC()
	code, err := TotpCode(secret, at)
	if err != nil {
		t.Fatalf("TotpCode failed: %v", err)
	}
	window := at.Unix() / totpPeriod
	if valid, err := VerifyTOTP(secret, code, at, &window); err == nil || valid {
		t.Fatalf("expected replay to be rejected, valid=%v err=%v", valid, err)
	}
	if valid, err := VerifyTOTP(secret, "abcdef", at, nil); err == nil || valid {
		t.Fatalf("expected malformed code to be rejected, valid=%v err=%v", valid, err)
	}
}
