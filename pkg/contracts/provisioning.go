package contracts

import "time"

// SSHPolicyState captures desired or observed OpenSSH configuration and active access diagnostics.
type SSHPolicyState struct {
	Port                   int    `json:"port"`
	PermitRootLogin        string `json:"permit_root_login"`
	PasswordAuthentication bool   `json:"password_authentication"`
	PubkeyAuthentication   bool   `json:"pubkey_authentication"`
	ActiveSSHUser          string `json:"active_ssh_user"`
	ActiveSSHPort          int    `json:"active_ssh_port"`
	AuthorizedKeyCount     int    `json:"authorized_key_count"`
	ConfigValid            bool   `json:"config_valid"`
	RecoveryGuidance       string `json:"recovery_guidance,omitempty"`
}

// FirewallStatusState captures observed UFW firewall status, active rules, and Docker exposure warnings.
type FirewallStatusState struct {
	Enabled               bool               `json:"enabled"`
	DefaultIncoming       string             `json:"default_incoming"`
	DefaultOutgoing       string             `json:"default_outgoing"`
	Rules                 []FirewallRuleSpec `json:"rules"`
	DockerLoopbackWarning string             `json:"docker_loopback_warning,omitempty"`
	LastAppliedAt         time.Time          `json:"last_applied_at,omitzero"`
}

// DockerStatusState captures Docker Engine, Compose plugin, log rotation, and resource counts.
type DockerStatusState struct {
	Installed             bool   `json:"installed"`
	DaemonRunning         bool   `json:"daemon_running"`
	EngineVersion         string `json:"engine_version"`
	ComposeVersion        string `json:"compose_version"`
	LogRotationConfigured bool   `json:"log_rotation_configured"`
	LogMaxSize            string `json:"log_max_size"`
	LogMaxFile            string `json:"log_max_file"`
	ContainerCount        int    `json:"container_count"`
	ImageCount            int    `json:"image_count"`
	VolumeCount           int    `json:"volume_count"`
}

// NginxSiteState describes a single Nginx virtual host configuration file.
type NginxSiteState struct {
	Domain       string `json:"domain"`
	UpstreamPort int    `json:"upstream_port"`
	EnableHTTPS  bool   `json:"enable_https"`
	Managed      bool   `json:"managed"`
	ConfigPath   string `json:"config_path"`
	ConfigValid  bool   `json:"config_valid"`
}

// NginxStatusState captures Nginx installation, service health, managed sites, and unmanaged configs.
type NginxStatusState struct {
	Installed        bool             `json:"installed"`
	ServiceRunning   bool             `json:"service_running"`
	Version          string           `json:"version"`
	ManagedDir       string           `json:"managed_dir"`
	ManagedSites     []NginxSiteState `json:"managed_sites"`
	UnmanagedConfigs []string         `json:"unmanaged_configs"`
}

// CertificateState captures TLS certificate issuance, expiration, and renewal readiness for a domain.
type CertificateState struct {
	Domain             string    `json:"domain"`
	Issuer             string    `json:"issuer"`
	Staging            bool      `json:"staging"`
	Status             string    `json:"status"`
	ExpiresAt          time.Time `json:"expires_at,omitzero"`
	DaysRemaining      int       `json:"days_remaining"`
	LastRenewedAt      time.Time `json:"last_renewed_at,omitzero"`
	LastCheckAt        time.Time `json:"last_check_at,omitzero"`
	RenewalTimerActive bool      `json:"renewal_timer_active"`
	LastError          string    `json:"last_error,omitempty"`
}

// ServerBaselineSnapshot aggregates the observed Phase 5 provisioning baseline for a managed server.
type ServerBaselineSnapshot struct {
	ServerID     string              `json:"server_id"`
	ObservedAt   time.Time           `json:"observed_at"`
	SSH          SSHPolicyState      `json:"ssh"`
	Firewall     FirewallStatusState `json:"firewall"`
	Docker       DockerStatusState   `json:"docker"`
	Nginx        NginxStatusState    `json:"nginx"`
	Certificates []CertificateState  `json:"certificates"`
}

// FirewallPreview models the before/after diff and lockout risk analysis prior to applying UFW changes.
type FirewallPreview struct {
	CurrentRules      []FirewallRuleSpec `json:"current_rules"`
	ProposedRules     []FirewallRuleSpec `json:"proposed_rules"`
	AddedSSHAllowRule bool               `json:"added_ssh_allow_rule"`
	Warnings          []string           `json:"warnings"`
	BlockedRisk       bool               `json:"blocked_risk"`
	BlockReason       string             `json:"block_reason,omitempty"`
}

// DockerCleanupPreview lists reclaimable unused Docker resources prior to explicit cleanup confirmation.
type DockerCleanupPreview struct {
	UnusedContainers []string `json:"unused_containers"`
	UnusedImages     []string `json:"unused_images"`
	UnusedVolumes    []string `json:"unused_volumes"`
	ReclaimableBytes int64    `json:"reclaimable_bytes"`
	Warning          string   `json:"warning"`
}
