package contracts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func generateTestEd25519Keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 keypair: %v", err)
	}
	return pub, priv
}

func makeValidEnvelope(now time.Time) OperationEnvelope {
	return OperationEnvelope{
		OperationID:    "op-123",
		ServerID:       "srv-456",
		Type:           OpServerInspect,
		IdempotencyKey: "idem-789",
		TimeoutSeconds: 120,
		IssuedAt:       now.Add(-time.Minute),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"checks":["os","docker"]}`),
	}
}

func TestCanonicalEnvelopeBytesDeterminism(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	loc := time.FixedZone("UTC+5:30", 5*3600+30*60)

	envA := OperationEnvelope{
		OperationID:    "op-1",
		ServerID:       "srv-1",
		Type:           OpNginxConfigureSite,
		IdempotencyKey: "idem-1",
		TimeoutSeconds: 60,
		IssuedAt:       now,
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"upstream_port": 8080, "domain": "app.example.com", "enable_https": true}`),
	}
	envB := OperationEnvelope{
		OperationID:    "op-1",
		ServerID:       "srv-1",
		Type:           OpNginxConfigureSite,
		IdempotencyKey: "idem-1",
		TimeoutSeconds: 60,
		IssuedAt:       now.In(loc),
		ExpiresAt:      now.Add(5 * time.Minute).In(loc),
		Payload:        json.RawMessage("{\n  \"domain\": \"app.example.com\",\n  \"enable_https\": true,\n  \"upstream_port\": 8080\n}"),
	}

	bA, err := CanonicalEnvelopeBytes(envA)
	if err != nil {
		t.Fatalf("canonicalize envA: %v", err)
	}
	bB, err := CanonicalEnvelopeBytes(envB)
	if err != nil {
		t.Fatalf("canonicalize envB: %v", err)
	}
	if !bytes.Equal(bA, bB) {
		t.Fatalf("canonical bytes mismatch:\nA: %s\nB: %s", bA, bB)
	}
}

func TestSignAndVerifyOperationEnvelope(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pub, priv := generateTestEd25519Keypair(t)
	env := makeValidEnvelope(now)

	signed, err := SignOperationEnvelope(env, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}
	if err := VerifyOperationEnvelope(signed, pub, now); err != nil {
		t.Fatalf("verify valid signed envelope failed: %v", err)
	}

	// JSON wire round-trip should still verify cleanly.
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("marshal signed envelope: %v", err)
	}
	var decoded SignedOperationEnvelope
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal signed envelope: %v", err)
	}
	if err := VerifyOperationEnvelope(decoded, pub, now); err != nil {
		t.Fatalf("verify round-tripped signed envelope failed: %v", err)
	}
}

func TestVerifyOperationEnvelopeTamperingAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	pub, priv := generateTestEd25519Keypair(t)
	otherPub, _ := generateTestEd25519Keypair(t)

	signed, err := SignOperationEnvelope(makeValidEnvelope(now), "cp-key-1", priv)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}

	tamperedServer := signed
	tamperedServer.Envelope.ServerID = "srv-evil"
	if err := VerifyOperationEnvelope(tamperedServer, pub, now); err == nil {
		t.Fatal("expected tampered server_id to fail verification")
	}

	tamperedPayload := signed
	tamperedPayload.Envelope.Payload = json.RawMessage(`{"checks":["ufw"]}`)
	if err := VerifyOperationEnvelope(tamperedPayload, pub, now); err == nil {
		t.Fatal("expected tampered payload to fail verification")
	}

	tamperedType := signed
	tamperedType.Envelope.Type = OpBackupRestore
	if err := VerifyOperationEnvelope(tamperedType, pub, now); err == nil {
		t.Fatal("expected tampered operation type to fail verification")
	}

	tamperedSig := signed
	tamperedSig.Signature = "AAAA" + signed.Signature[4:]
	if err := VerifyOperationEnvelope(tamperedSig, pub, now); err == nil {
		t.Fatal("expected tampered signature to fail verification")
	}

	if err := VerifyOperationEnvelope(signed, otherPub, now); err == nil {
		t.Fatal("expected wrong public key to fail verification")
	}

	// Valid signature on an expired envelope must still be rejected by env.Validate(now).
	expiredEnv := makeValidEnvelope(now)
	expiredEnv.ExpiresAt = now.Add(-time.Second)
	signedExpired, err := SignOperationEnvelope(expiredEnv, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("sign expired envelope: %v", err)
	}
	if err := VerifyOperationEnvelope(signedExpired, pub, now); err == nil {
		t.Fatal("expected expired envelope to fail verification")
	}

	// Valid signature on an unallowlisted operation must still be rejected.
	disallowedEnv := makeValidEnvelope(now)
	disallowedEnv.Type = OperationType("shell.exec")
	signedDisallowed, err := SignOperationEnvelope(disallowedEnv, "cp-key-1", priv)
	if err != nil {
		t.Fatalf("sign disallowed envelope: %v", err)
	}
	if err := VerifyOperationEnvelope(signedDisallowed, pub, now); err == nil {
		t.Fatal("expected unallowlisted operation envelope to fail verification")
	}

	if _, err := SignOperationEnvelope(makeValidEnvelope(now), "", priv); err == nil {
		t.Fatal("expected empty key_id to fail signing")
	}
	if _, err := SignOperationEnvelope(makeValidEnvelope(now), "cp-key-1", ed25519.PrivateKey("short")); err == nil {
		t.Fatal("expected invalid private key size to fail signing")
	}
}

func TestAgentWireProtocolJSONRoundTrips(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	_, priv := generateTestEd25519Keypair(t)
	signed, err := SignOperationEnvelope(makeValidEnvelope(now), "cp-key-1", priv)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}

	preflight := HostPreflightReport{
		OSDistro:           "ubuntu",
		OSVersion:          "24.04",
		Arch:               "amd64",
		Kernel:             "6.8.0-45-generic",
		CPUCores:           4,
		MemoryBytes:        8 * 1024 * 1024 * 1024,
		DiskTotalBytes:     80 * 1024 * 1024 * 1024,
		DiskFreeBytes:      60 * 1024 * 1024 * 1024,
		DockerInstalled:    true,
		UFWInstalled:       true,
		NginxInstalled:     true,
		CertbotInstalled:   false,
		ActiveSSHPort:      22,
		ActiveSSHUser:      "ubuntu",
		HostKeyFingerprint: "SHA256:abcdef123456",
	}
	assertJSONRoundTrip(t, preflight)

	plan := ProvisioningPlan{
		ServerID:    "srv-456",
		GeneratedAt: now,
		Supported:   true,
		Steps: []ProvisioningPlanStep{
			{
				ID:           "install-agent",
				Title:        "Install GoDeploy agent",
				Description:  "Create system user and systemd unit for godeploy-agent",
				RequiresRoot: true,
				Reversible:   true,
			},
		},
		PrivilegeRequirements: []string{"sudo systemctl daemon-reload"},
		RevocationGuidance:    "Revoke agent certificate and run systemctl disable --now godeploy-agent",
		RequiresApproval:      true,
	}
	assertJSONRoundTrip(t, plan)

	assertJSONRoundTrip(t, AgentEnrollRequest{
		ServerID:        "srv-456",
		EnrollmentToken: "tok-one-time",
		PublicKeyPEM:    "-----BEGIN PUBLIC KEY-----\nMCow...\n-----END PUBLIC KEY-----",
		AgentVersion:    "0.1.0",
	})
	assertJSONRoundTrip(t, AgentEnrollResponse{
		ServerID:                        "srv-456",
		AgentID:                         "agent-1",
		CertPEM:                         "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
		CACertPEM:                       "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
		ControlPlaneSigningPubKeyBase64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		SigningKeyID:                    "cp-key-1",
		HeartbeatIntervalSeconds:        30,
	})
	assertJSONRoundTrip(t, AgentHeartbeatRequest{
		ServerID:               "srv-456",
		AgentVersion:           "0.1.0",
		OSDistro:               "ubuntu",
		OSVersion:              "24.04",
		Arch:                   "amd64",
		CPUCores:               4,
		MemoryBytes:            8589934592,
		DiskTotalBytes:         85899345920,
		DiskFreeBytes:          64424509440,
		DockerStatus:           "active",
		FirewallStatus:         "active",
		UptimeSeconds:          3600,
		LastAppliedOperationID: "op-123",
		LastAppliedAt:          now,
	})
	assertJSONRoundTrip(t, AgentHeartbeatResponse{
		Status:              "ok",
		DesiredAgentVersion: "0.1.1",
		UpgradeAvailable:    true,
		ServerTime:          now,
	})
	assertJSONRoundTrip(t, AgentPollRequest{
		ServerID:       "srv-456",
		MaxWaitSeconds: 25,
	})
	assertJSONRoundTrip(t, AgentPollResponse{
		Operation: &signed,
	})
	assertJSONRoundTrip(t, AgentResultRequest{
		Result: OperationResult{
			OperationID:    "op-123",
			IdempotencyKey: "idem-789",
			State:          JobStateSucceeded,
			ExitCode:       0,
			Summary:        "Inspection completed",
			StartedAt:      now.Add(-2 * time.Second),
			CompletedAt:    now,
		},
		Logs: []OperationLogChunk{
			{
				OperationID: "op-123",
				Sequence:    1,
				Stream:      "stdout",
				Line:        "ok",
				OccurredAt:  now,
			},
		},
		Events: []OperationProgressEvent{
			{
				OperationID: "op-123",
				Sequence:    1,
				Step:        "done",
				Message:     "Inspection completed",
				Percent:     100,
				OccurredAt:  now,
			},
		},
	})
}

func assertJSONRoundTrip[T any](t *testing.T, v T) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %T: %v", v, err)
	}
	reMarshaled, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("re-marshal %T: %v", v, err)
	}
	if !bytes.Equal(raw, reMarshaled) {
		t.Fatalf("json round-trip mismatch for %T:\nwant: %s\ngot:  %s", v, raw, reMarshaled)
	}
}
