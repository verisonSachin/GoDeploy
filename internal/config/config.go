package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ControlPlaneConfig holds runtime configuration for the GoDeploy API and scheduler.
type ControlPlaneConfig struct {
	Env              string
	HTTPAddr         string
	DatabaseURL      string
	LogLevel         string
	LogFormat        string
	EncryptionKeyHex string
	ShutdownTimeout  time.Duration
}

// LoadControlPlaneFromEnv reads control-plane configuration from process environment variables.
func LoadControlPlaneFromEnv() (ControlPlaneConfig, error) {
	return LoadControlPlane(os.Getenv)
}

// LoadControlPlane reads and validates control-plane configuration using the supplied lookup function.
func LoadControlPlane(getenv func(string) string) (ControlPlaneConfig, error) {
	cfg := ControlPlaneConfig{
		Env:              envOrDefault(getenv, "GODEPLOY_ENV", "development"),
		HTTPAddr:         envOrDefault(getenv, "GODEPLOY_HTTP_ADDR", ":8080"),
		DatabaseURL:      strings.TrimSpace(getenv("GODEPLOY_DATABASE_URL")),
		LogLevel:         strings.ToLower(envOrDefault(getenv, "GODEPLOY_LOG_LEVEL", "info")),
		LogFormat:        strings.ToLower(envOrDefault(getenv, "GODEPLOY_LOG_FORMAT", "json")),
		EncryptionKeyHex: strings.TrimSpace(getenv("GODEPLOY_ENCRYPTION_KEY")),
		ShutdownTimeout:  15 * time.Second,
	}

	if raw := strings.TrimSpace(getenv("GODEPLOY_SHUTDOWN_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return ControlPlaneConfig{}, fmt.Errorf("invalid GODEPLOY_SHUTDOWN_TIMEOUT: %w", err)
		}
		cfg.ShutdownTimeout = d
	}

	if err := cfg.Validate(); err != nil {
		return ControlPlaneConfig{}, err
	}
	return cfg, nil
}

// Validate checks control-plane configuration invariants.
func (c ControlPlaneConfig) Validate() error {
	switch c.Env {
	case "development", "test", "staging", "production":
	default:
		return fmt.Errorf("invalid GODEPLOY_ENV %q: must be development, test, staging, or production", c.Env)
	}
	if strings.TrimSpace(c.HTTPAddr) == "" {
		return errors.New("GODEPLOY_HTTP_ADDR must not be empty")
	}
	if err := validateLogSettings(c.LogLevel, c.LogFormat); err != nil {
		return err
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("GODEPLOY_SHUTDOWN_TIMEOUT must be positive")
	}
	if c.Env == "production" {
		if c.DatabaseURL == "" {
			return errors.New("GODEPLOY_DATABASE_URL is required in production")
		}
		if len(c.EncryptionKeyHex) != 64 {
			return errors.New("GODEPLOY_ENCRYPTION_KEY must be a 64-char hex key in production")
		}
	}
	if c.EncryptionKeyHex != "" && !isHexString(c.EncryptionKeyHex, 64) {
		return errors.New("GODEPLOY_ENCRYPTION_KEY must be 64 hexadecimal characters (32 bytes)")
	}
	return nil
}

// AgentConfig holds runtime configuration for the GoDeploy VPS server agent.
type AgentConfig struct {
	ServerID          string
	ControlPlaneURL   string
	DataDir           string
	HeartbeatInterval time.Duration
	LogLevel          string
	LogFormat         string
	TLSCertPath       string
	TLSKeyPath        string
	CACertPath        string
}

// LoadAgentFromEnv reads agent configuration from process environment variables.
func LoadAgentFromEnv() (AgentConfig, error) {
	return LoadAgent(os.Getenv)
}

// LoadAgent reads and validates agent configuration using the supplied lookup function.
func LoadAgent(getenv func(string) string) (AgentConfig, error) {
	cfg := AgentConfig{
		ServerID:          strings.TrimSpace(getenv("GODEPLOY_AGENT_SERVER_ID")),
		ControlPlaneURL:   strings.TrimSpace(getenv("GODEPLOY_CONTROL_PLANE_URL")),
		DataDir:           envOrDefault(getenv, "GODEPLOY_AGENT_DATA_DIR", "/var/lib/godeploy-agent"),
		HeartbeatInterval: 15 * time.Second,
		LogLevel:          strings.ToLower(envOrDefault(getenv, "GODEPLOY_LOG_LEVEL", "info")),
		LogFormat:         strings.ToLower(envOrDefault(getenv, "GODEPLOY_LOG_FORMAT", "json")),
		TLSCertPath:       strings.TrimSpace(getenv("GODEPLOY_AGENT_TLS_CERT")),
		TLSKeyPath:        strings.TrimSpace(getenv("GODEPLOY_AGENT_TLS_KEY")),
		CACertPath:        strings.TrimSpace(getenv("GODEPLOY_AGENT_CA_CERT")),
	}

	if raw := strings.TrimSpace(getenv("GODEPLOY_AGENT_HEARTBEAT_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return AgentConfig{}, fmt.Errorf("invalid GODEPLOY_AGENT_HEARTBEAT_INTERVAL: %w", err)
		}
		cfg.HeartbeatInterval = d
	}

	if err := cfg.Validate(); err != nil {
		return AgentConfig{}, err
	}
	return cfg, nil
}

// Validate checks agent configuration invariants.
func (c AgentConfig) Validate() error {
	if c.ServerID == "" {
		return errors.New("GODEPLOY_AGENT_SERVER_ID is required")
	}
	if !strings.HasPrefix(c.ControlPlaneURL, "https://") && !strings.HasPrefix(c.ControlPlaneURL, "http://") {
		return errors.New("GODEPLOY_CONTROL_PLANE_URL must start with https:// or http://")
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("GODEPLOY_AGENT_DATA_DIR must not be empty")
	}
	if c.HeartbeatInterval < time.Second || c.HeartbeatInterval > 5*time.Minute {
		return errors.New("GODEPLOY_AGENT_HEARTBEAT_INTERVAL must be between 1s and 5m")
	}
	if err := validateLogSettings(c.LogLevel, c.LogFormat); err != nil {
		return err
	}
	return nil
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func validateLogSettings(level, format string) error {
	switch level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid GODEPLOY_LOG_LEVEL %q", level)
	}
	switch format {
	case "json", "text":
	default:
		return fmt.Errorf("invalid GODEPLOY_LOG_FORMAT %q", format)
	}
	return nil
}

func isHexString(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i += 2 {
		if _, err := strconv.ParseUint(s[i:i+2], 16, 8); err != nil {
			return false
		}
	}
	return true
}
