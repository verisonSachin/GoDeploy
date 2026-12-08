package contracts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func generateTestECDSAKeyPair(t *testing.T) (pubPEM string, privPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
}

func TestSealAndUnsealSecretsForAgent(t *testing.T) {
	t.Parallel()
	pubPEM, privPEM := generateTestECDSAKeyPair(t)
	_, wrongPrivPEM := generateTestECDSAKeyPair(t)

	bundle, err := SealSecretsForAgent(pubPEM, map[string]string{
		"DATABASE_PASSWORD": "super-secret-value",
		"API_KEY":           "key-1234",
	})
	if err != nil {
		t.Fatalf("SealSecretsForAgent failed: %v", err)
	}
	if strings.Contains(bundle.Ciphertext, "super-secret-value") {
		t.Fatal("ciphertext contains plaintext secret")
	}

	if _, err := UnsealSecretsForAgent(wrongPrivPEM, bundle); err == nil {
		t.Fatal("expected wrong agent private key to fail decryption")
	}

	got, err := UnsealSecretsForAgent(privPEM, bundle)
	if err != nil {
		t.Fatalf("UnsealSecretsForAgent failed: %v", err)
	}
	if got["DATABASE_PASSWORD"] != "super-secret-value" || got["API_KEY"] != "key-1234" {
		t.Fatalf("unexpected unsealed secrets: %+v", got)
	}
}

func TestValidateApplicationDeployPayloadMigrationHooksAndBackup(t *testing.T) {
	t.Parallel()

	valid := ApplicationDeployPayload{
		ApplicationID:     "app-1",
		Environment:       "production",
		ImageRef:          "ghcr.io/acme/app:v1",
		ContainerPort:     8080,
		BindLoopback:      true,
		PreDeployBackup:   true,
		BackupSQLitePath:  "/var/lib/godeploy/data/app.db",
		BackupDestination: "/var/lib/godeploy/backups/app.db.bak",
		MigrationHooks: []MigrationHook{
			{Name: "db-migrate", Command: "/app/migrate", Args: []string{"up"}, Order: 1, TimeoutSeconds: 120},
		},
	}
	raw, _ := json.Marshal(valid)
	if err := ValidatePayload(OpApplicationDeploy, raw); err != nil {
		t.Fatalf("expected valid payload, got %v", err)
	}

	shellHook := valid
	shellHook.MigrationHooks = []MigrationHook{{Name: "bad", Command: "/bin/sh", Args: []string{"-c", "echo hi"}}}
	rawBad, _ := json.Marshal(shellHook)
	if err := ValidatePayload(OpApplicationDeploy, rawBad); err == nil {
		t.Fatal("expected shell migration hook command to be rejected")
	}
}
