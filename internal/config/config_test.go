package config

import (
	"testing"
	"time"
)

func mapLookup(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestLoadControlPlaneDefaultsAndValidation(t *testing.T) {
	cfg, err := LoadControlPlane(mapLookup(map[string]string{}))
	if err != nil {
		t.Fatalf("expected development defaults to validate, got: %v", err)
	}
	if cfg.Env != "development" || cfg.HTTPAddr != ":8080" || cfg.ShutdownTimeout != 15*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	_, err = LoadControlPlane(mapLookup(map[string]string{
		"GODEPLOY_ENV": "production",
	}))
	if err == nil {
		t.Fatal("expected production config without DB URL and encryption key to fail")
	}

	_, err = LoadControlPlane(mapLookup(map[string]string{
		"GODEPLOY_ENCRYPTION_KEY": "not-hex",
	}))
	if err == nil {
		t.Fatal("expected malformed encryption key to fail")
	}

	prodCfg, err := LoadControlPlane(mapLookup(map[string]string{
		"GODEPLOY_ENV":            "production",
		"GODEPLOY_DATABASE_URL":   "postgres://godeploy:secret@db:5432/godeploy?sslmode=require",
		"GODEPLOY_ENCRYPTION_KEY": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}))
	if err != nil {
		t.Fatalf("expected valid production config, got: %v", err)
	}
	if prodCfg.LogFormat != "json" {
		t.Fatalf("expected json log format default, got %q", prodCfg.LogFormat)
	}
}

func TestLoadAgentValidation(t *testing.T) {
	if _, err := LoadAgent(mapLookup(map[string]string{})); err == nil {
		t.Fatal("expected missing server ID and URL to fail")
	}

	cfg, err := LoadAgent(mapLookup(map[string]string{
		"GODEPLOY_AGENT_SERVER_ID":          "srv-01",
		"GODEPLOY_CONTROL_PLANE_URL":        "https://cp.example.com",
		"GODEPLOY_AGENT_HEARTBEAT_INTERVAL": "10s",
	}))
	if err != nil {
		t.Fatalf("expected valid agent config, got: %v", err)
	}
	if cfg.HeartbeatInterval != 10*time.Second {
		t.Fatalf("expected 10s heartbeat, got %v", cfg.HeartbeatInterval)
	}
}
