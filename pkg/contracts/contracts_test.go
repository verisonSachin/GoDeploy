package contracts

import (
	"encoding/json"
	"testing"
	"time"
)

func TestOperationAllowlistAndEnvelopeValidation(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	valid := OperationEnvelope{
		OperationID:    "op-123",
		ServerID:       "srv-1",
		Type:           OpServerInspect,
		IdempotencyKey: "idem-123",
		TimeoutSeconds: 60,
		IssuedAt:       now.Add(-time.Minute),
		ExpiresAt:      now.Add(5 * time.Minute),
		Payload:        json.RawMessage(`{"check":"baseline"}`),
	}
	if err := valid.Validate(now); err != nil {
		t.Fatalf("expected valid envelope, got error: %v", err)
	}

	disallowed := valid
	disallowed.Type = OperationType("shell.exec")
	if err := disallowed.Validate(now); err == nil {
		t.Fatal("expected unallowlisted operation type to fail validation")
	}

	expired := valid
	expired.ExpiresAt = now.Add(-time.Second)
	if err := expired.Validate(now); err == nil {
		t.Fatal("expected expired operation envelope to fail validation")
	}

	invalidTimeout := valid
	invalidTimeout.TimeoutSeconds = 0
	if err := invalidTimeout.Validate(now); err == nil {
		t.Fatal("expected zero timeout to fail validation")
	}
}

func TestStateAndRoleValidators(t *testing.T) {
	if !ServerStateReady.IsValid() || ServerState("Bogus").IsValid() {
		t.Fatal("unexpected ServerState validation result")
	}
	if !JobStateUnknown.IsValid() || !JobStateUnknown.IsTerminal() || JobStateRunning.IsTerminal() {
		t.Fatal("unexpected JobState validation result")
	}
	if !DeploymentStateHealthChecking.IsValid() || DeploymentState("Unknown").IsValid() {
		t.Fatal("unexpected DeploymentState validation result")
	}
	if !RoleOperator.IsValid() || Role("SuperAdmin").IsValid() {
		t.Fatal("unexpected Role validation result")
	}
}
