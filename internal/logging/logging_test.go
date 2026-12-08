package logging

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoggerRedactsSensitiveAttributes(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("info", "json", &buf)
	if err != nil {
		t.Fatalf("unexpected error creating logger: %v", err)
	}

	logger.Info("boot",
		"service", "api",
		"api_token", "super-secret-value",
		"db_password", "hunter2",
	)

	out := buf.String()
	if strings.Contains(out, "super-secret-value") || strings.Contains(out, "hunter2") {
		t.Fatalf("expected secret values to be redacted, got: %s", out)
	}
	if !strings.Contains(out, RedactedPlaceholder) || !strings.Contains(out, `"service":"api"`) {
		t.Fatalf("unexpected log output: %s", out)
	}
}

func TestRedactMapNested(t *testing.T) {
	out := RedactMap(map[string]any{
		"server_id": "srv-1",
		"ssh_key":   "PRIVATE",
		"nested": map[string]any{
			"registry_token": "ghp_123",
			"region":         "eu-central",
		},
	})

	if out["ssh_key"] != RedactedPlaceholder {
		t.Fatalf("expected ssh_key redacted, got %v", out["ssh_key"])
	}
	nested := out["nested"].(map[string]any)
	if nested["registry_token"] != RedactedPlaceholder || nested["region"] != "eu-central" {
		t.Fatalf("unexpected nested redaction: %+v", nested)
	}
}
