package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

type stubServerDataProvider struct {
	servers []ServerSummaryView
	details map[string]ServerDetailView
	errByID map[string]error
}

type stubApplicationLister struct {
	applications []ApplicationSummaryView
	err          error
}

func (s stubApplicationLister) ListApplications(_ context.Context, _ *http.Request) ([]ApplicationSummaryView, error) {
	return s.applications, s.err
}

func (s stubServerDataProvider) ListServers(_ context.Context, _ *http.Request) ([]ServerSummaryView, error) {
	return s.servers, nil
}

func (s stubServerDataProvider) GetServerBaseline(_ context.Context, _ *http.Request, serverID string) (ServerDetailView, error) {
	if err, ok := s.errByID[serverID]; ok {
		return ServerDetailView{}, err
	}
	d, ok := s.details[serverID]
	if !ok {
		return ServerDetailView{}, ErrNotFound
	}
	return d, nil
}

func TestWebRoutes(t *testing.T) {
	h, err := NewHandler("development", "0.1.0")
	if err != nil {
		t.Fatalf("failed to create web handler: %v", err)
	}
	mux := http.NewServeMux()
	h.Register(mux)

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/", "GoDeploy"},
		{"/login", "Sign in to GoDeploy"},
		{"/servers", "Managed Servers"},
		{"/applications", "Applications"},
		{"/partials/status", "Control Plane: Online"},
		{"/static/app.css", "--bg:"},
		{"/static/domain-preflight.js", "domain-dns-preflight"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("unexpected response on %s: code=%d body=%s", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestWebApplicationListEscapesUntrustedValues(t *testing.T) {
	h, err := NewHandler("test", "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	h.SetApplicationLister(stubApplicationLister{applications: []ApplicationSummaryView{
		{
			ID: "app-1", Name: "<script>alert(1)</script>", Slug: "web",
			Project: "Website", RepositoryURL: "https://github.com/acme/web.git",
			Branch: "main", BuildMode: "managed", ContainerPort: 8080,
		},
	}})
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodGet, "/applications", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<script>alert(1)</script>") ||
		!strings.Contains(rec.Body.String(), "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("application name was not HTML-escaped: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "127.0.0.1:8080") {
		t.Fatal("expected loopback-bound application port in list")
	}
}

func TestWebServerBaselinePages(t *testing.T) {
	h, err := NewHandler("production", "0.1.0")
	if err != nil {
		t.Fatalf("failed to create web handler: %v", err)
	}

	provider := stubServerDataProvider{
		servers: []ServerSummaryView{
			{
				ID:              "srv-1",
				OrganizationID:  "org-1",
				Name:            "prod-web-1",
				Host:            "203.0.113.50",
				SSHPort:         22,
				SSHUser:         "deploy",
				State:           string(contracts.ServerStateReady),
				OSDistro:        "ubuntu",
				OSVersion:       "24.04",
				Arch:            "amd64",
				AgentVersion:    "0.1.0",
				LastHeartbeatAt: "2026-12-07T06:00:00Z",
			},
		},
		details: map[string]ServerDetailView{
			"srv-1": {
				Server: ServerSummaryView{
					ID:             "srv-1",
					OrganizationID: "org-1",
					Name:           "prod-web-1",
					Host:           "203.0.113.50",
					SSHPort:        22,
					SSHUser:        "deploy",
					State:          string(contracts.ServerStateReady),
					OSDistro:       "ubuntu",
					OSVersion:      "24.04",
					Arch:           "amd64",
					AgentVersion:   "0.1.0",
				},
				DesiredSSH: contracts.SSHPolicyState{
					Port:                   22,
					PermitRootLogin:        "no",
					PasswordAuthentication: false,
					PubkeyAuthentication:   true,
					AuthorizedKeyCount:     1,
				},
				AuthorizedKeyCount: 1,
				SSHKeys: []SSHKeySummaryView{
					{
						Username:    "deploy",
						Fingerprint: "SHA256:testfingerprint123",
						Comment:     "ops-laptop",
						Verified:    true,
					},
				},
				DesiredFirewall: contracts.FirewallStatusState{Enabled: true},
				FirewallRules: []contracts.FirewallRuleSpec{
					{
						Direction:   "in",
						Action:      "allow",
						Protocol:    "tcp",
						Port:        22,
						SourceCIDR:  "0.0.0.0/0",
						Description: "Allow SSH",
					},
				},
				DesiredDocker: contracts.DockerStatusState{
					Installed:             true,
					LogRotationConfigured: true,
					LogMaxSize:            "10m",
					LogMaxFile:            "3",
				},
				ObservedDocker: contracts.DockerStatusState{
					Installed:     true,
					EngineVersion: "27.3.1",
				},
				DesiredNginx:  contracts.NginxStatusState{Installed: true},
				ObservedNginx: contracts.NginxStatusState{Installed: true, ServiceRunning: true},
				NginxSites: []NginxSiteView{
					{
						Domain:       "app.example.com",
						UpstreamPort: 8080,
						EnableHTTPS:  true,
						Managed:      true,
						ConfigPath:   "/etc/nginx/godeploy.d/app.example.com.conf",
					},
				},
				Certificates: []CertificateView{
					{
						Domain:    "app.example.com",
						Issuer:    "letsencrypt",
						Status:    "active",
						Staging:   false,
						ExpiresAt: "2027-03-01T00:00:00Z",
					},
				},
			},
		},
		errByID: map[string]error{
			"forbidden":    auth.ErrForbidden,
			"unauthorized": ErrUnauthorized,
		},
	}
	h.SetServerDataProviders(provider, provider)

	mux := http.NewServeMux()
	h.Register(mux)

	req := httptest.NewRequest(http.MethodGet, "/servers", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /servers, got %d", rec.Code)
	}
	for _, want := range []string{"prod-web-1", "203.0.113.50:22", "Ready", "/servers/srv-1"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("expected %q in /servers HTML", want)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/servers/srv-1", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /servers/srv-1, got %d", rec.Code)
	}
	for _, want := range []string{
		"prod-web-1",
		"1 Public Keys",
		"SHA256:testfingerprint123",
		"Docker-published ports can bypass UFW rules",
		"10m / 3 files",
		"app.example.com",
		"127.0.0.1:8080",
		"2027-03-01T00:00:00Z",
		"/api/v1/orgs/org-1/servers/srv-1/domains/preflight",
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("expected %q in /servers/srv-1 HTML", want)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/servers/missing", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown server, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/servers/forbidden", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on forbidden server, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/servers/unauthorized", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthorized server, got %d", rec.Code)
	}
}
