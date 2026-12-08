package contracts

import (
	"testing"
	"time"
)

func TestProvisioningModelsJSONRoundTrips(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	snapshot := ServerBaselineSnapshot{
		ServerID:   "srv-1",
		ObservedAt: now,
		SSH: SSHPolicyState{
			Port:                   22,
			PermitRootLogin:        "prohibit-password",
			PasswordAuthentication: false,
			PubkeyAuthentication:   true,
			ActiveSSHUser:          "deploy",
			ActiveSSHPort:          22,
			AuthorizedKeyCount:     2,
			ConfigValid:            true,
			RecoveryGuidance:       "Use cloud console if sshd fails to reload",
		},
		Firewall: FirewallStatusState{
			Enabled:         true,
			DefaultIncoming: "deny",
			DefaultOutgoing: "allow",
			Rules: []FirewallRuleSpec{
				{
					Direction:   "in",
					Action:      "allow",
					Protocol:    "tcp",
					Port:        22,
					SourceCIDR:  "0.0.0.0/0",
					Description: "SSH",
				},
			},
			DockerLoopbackWarning: "Container 0.0.0.0:8080 bypasses UFW",
			LastAppliedAt:         now,
		},
		Docker: DockerStatusState{
			Installed:             true,
			DaemonRunning:         true,
			EngineVersion:         "27.3.1",
			ComposeVersion:        "2.29.7",
			LogRotationConfigured: true,
			LogMaxSize:            "10m",
			LogMaxFile:            "5",
			ContainerCount:        3,
			ImageCount:            5,
			VolumeCount:           2,
		},
		Nginx: NginxStatusState{
			Installed:      true,
			ServiceRunning: true,
			Version:        "1.24.0",
			ManagedDir:     "/etc/nginx/sites-enabled/godeploy",
			ManagedSites: []NginxSiteState{
				{
					Domain:       "app.example.com",
					UpstreamPort: 8080,
					EnableHTTPS:  true,
					Managed:      true,
					ConfigPath:   "/etc/nginx/sites-available/godeploy-app.example.com.conf",
					ConfigValid:  true,
				},
			},
			UnmanagedConfigs: []string{"/etc/nginx/sites-enabled/default"},
		},
		Certificates: []CertificateState{
			{
				Domain:             "app.example.com",
				Issuer:             "letsencrypt",
				Staging:            false,
				Status:             "valid",
				ExpiresAt:          now.Add(60 * 24 * time.Hour),
				DaysRemaining:      60,
				LastRenewedAt:      now.Add(-30 * 24 * time.Hour),
				LastCheckAt:        now,
				RenewalTimerActive: true,
			},
		},
	}
	assertJSONRoundTrip(t, snapshot)

	fwPreview := FirewallPreview{
		CurrentRules: snapshot.Firewall.Rules,
		ProposedRules: []FirewallRuleSpec{
			{Direction: "in", Action: "allow", Protocol: "tcp", Port: 22, Description: "SSH"},
			{Direction: "in", Action: "allow", Protocol: "tcp", PortRange: "8000:8010", Description: "App range"},
		},
		AddedSSHAllowRule: true,
		Warnings:          []string{"Existing rules will be replaced"},
		BlockedRisk:       false,
	}
	assertJSONRoundTrip(t, fwPreview)

	cleanupPreview := DockerCleanupPreview{
		UnusedContainers: []string{"old-web"},
		UnusedImages:     []string{"ghcr.io/org/app:old"},
		UnusedVolumes:    []string{"orphan-cache"},
		ReclaimableBytes: 512 * 1024 * 1024,
		Warning:          "Verify persistent SQLite volumes are not listed before pruning",
	}
	assertJSONRoundTrip(t, cleanupPreview)
}
