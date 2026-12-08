package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"

	"github.com/godeploy/godeploy/internal/auth"
	"github.com/godeploy/godeploy/pkg/contracts"
)

//go:embed templates/*.html static/*
var embeddedFS embed.FS

const defaultDockerLoopbackWarning = "Docker-published ports can bypass UFW rules because Docker manages iptables directly. Managed GoDeploy application containers bind to 127.0.0.1 by default."

var (
	ErrNotFound     = errors.New("server not found")
	ErrUnauthorized = errors.New("authentication required")
	ErrForbidden    = auth.ErrForbidden
)

// OverviewViewModel provides template data for the GoDeploy web console.
type OverviewViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	Error     string
}

type ApplicationSummaryView struct {
	ID               string
	Name             string
	Slug             string
	Project          string
	ServerID         string
	Branch           string
	RepositoryURL    string
	BuildMode        string
	ImageRef         string
	ContainerPort    int
	EnvironmentNames []string
}

type ApplicationsPageViewModel struct {
	Title        string
	Version      string
	Env          string
	Status       string
	ActiveNav    string
	Applications []ApplicationSummaryView
}

// ServerSummaryView holds non-sensitive server summary metadata for the servers index page.
type ServerSummaryView struct {
	ID              string
	OrganizationID  string
	Name            string
	Host            string
	SSHPort         int
	SSHUser         string
	State           string
	OSDistro        string
	OSVersion       string
	Arch            string
	AgentVersion    string
	LastHeartbeatAt string
}

func (h *Handler) SetApplicationLister(lister ApplicationLister) {
	h.applicationLister = lister
}

// SSHKeySummaryView displays public SSH key metadata without any secret material.
type SSHKeySummaryView struct {
	Username    string
	Fingerprint string
	Comment     string
	Verified    bool
}

func (h *Handler) Applications(w http.ResponseWriter, r *http.Request) {
	var list []ApplicationSummaryView
	if h.applicationLister != nil {
		var err error
		list, err = h.applicationLister.ListApplications(r.Context(), r)
		if err != nil {
			switch {
			case errors.Is(err, ErrUnauthorized), errors.Is(err, auth.ErrUnauthenticated):
				http.Error(w, "authentication required", http.StatusUnauthorized)
			case errors.Is(err, ErrForbidden), errors.Is(err, auth.ErrForbidden):
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.Error(w, "failed to load applications", http.StatusInternalServerError)
			}
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.applicationsTmpl.ExecuteTemplate(w, "layout", ApplicationsPageViewModel{
		Title: "Applications", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "applications", Applications: list,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// NginxSiteView displays managed Nginx reverse-proxy site state.
type NginxSiteView struct {
	Domain       string
	UpstreamPort int
	EnableHTTPS  bool
	Managed      bool
	ConfigPath   string
}

// CertificateView displays TLS certificate status and expiry metadata.
type CertificateView struct {
	Domain    string
	Issuer    string
	Status    string
	Staging   bool
	ExpiresAt string
	LastError string
}

// ServerDetailView aggregates desired and observed Phase 5 server baseline state for rendering.
type ServerDetailView struct {
	Server                ServerSummaryView
	DesiredSSH            contracts.SSHPolicyState
	ObservedSSH           contracts.SSHPolicyState
	AuthorizedKeyCount    int
	SSHKeys               []SSHKeySummaryView
	DesiredFirewall       contracts.FirewallStatusState
	ObservedFirewall      contracts.FirewallStatusState
	FirewallRules         []contracts.FirewallRuleSpec
	DockerLoopbackWarning string
	DesiredDocker         contracts.DockerStatusState
	ObservedDocker        contracts.DockerStatusState
	DesiredNginx          contracts.NginxStatusState
	ObservedNginx         contracts.NginxStatusState
	NginxSites            []NginxSiteView
	Certificates          []CertificateView
}

// ServersPageViewModel provides template data for GET /servers.
type ServersPageViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	Servers   []ServerSummaryView
}

// ServerDetailPageViewModel provides template data for GET /servers/{serverID}.
type ServerDetailPageViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	Detail    ServerDetailView
}

// ServerLister lists servers accessible to the incoming HTTP request.
type ServerLister interface {
	ListServers(ctx context.Context, r *http.Request) ([]ServerSummaryView, error)
}

// BaselineProvider retrieves server metadata and Phase 5 baseline state for a specific server.
type BaselineProvider interface {
	GetServerBaseline(ctx context.Context, r *http.Request, serverID string) (ServerDetailView, error)
}

type ApplicationLister interface {
	ListApplications(ctx context.Context, r *http.Request) ([]ApplicationSummaryView, error)
}

// Handler serves embedded Go HTML templates, HTMX partials, and static assets.
type Handler struct {
	overviewTmpl      *template.Template
	loginTmpl         *template.Template
	serversTmpl       *template.Template
	serverDetailTmpl  *template.Template
	applicationsTmpl  *template.Template
	partialTmpl       *template.Template
	staticHTTP        http.Handler
	version           string
	env               string
	serverLister      ServerLister
	baselineProvider  BaselineProvider
	applicationLister ApplicationLister
}

// NewHandler parses embedded templates and prepares static asset serving.
func NewHandler(env, version string) (*Handler, error) {
	if version == "" {
		version = "dev"
	}
	overviewTmpl, err := template.ParseFS(embeddedFS, "templates/layout.html", "templates/overview.html")
	if err != nil {
		return nil, err
	}
	applicationsTmpl, err := template.ParseFS(embeddedFS, "templates/layout.html", "templates/applications.html")
	if err != nil {
		return nil, err
	}
	loginTmpl, err := template.ParseFS(embeddedFS, "templates/layout.html", "templates/login.html")
	if err != nil {
		return nil, err
	}
	serversTmpl, err := template.ParseFS(embeddedFS, "templates/layout.html", "templates/servers.html")
	if err != nil {
		return nil, err
	}
	serverDetailTmpl, err := template.ParseFS(embeddedFS, "templates/layout.html", "templates/server_detail.html")
	if err != nil {
		return nil, err
	}
	partialTmpl, err := template.ParseFS(embeddedFS, "templates/status_partial.html")
	if err != nil {
		return nil, err
	}
	staticSub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		return nil, err
	}
	return &Handler{
		overviewTmpl:     overviewTmpl,
		loginTmpl:        loginTmpl,
		serversTmpl:      serversTmpl,
		serverDetailTmpl: serverDetailTmpl,
		applicationsTmpl: applicationsTmpl,
		partialTmpl:      partialTmpl,
		staticHTTP:       http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))),
		version:          version,
		env:              env,
	}, nil
}

// SetServerDataProviders configures optional live server listing and baseline providers.
func (h *Handler) SetServerDataProviders(lister ServerLister, baseline BaselineProvider) {
	h.serverLister = lister
	h.baselineProvider = baseline
}

// Register attaches web console routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /", h.Overview)
	mux.HandleFunc("GET /login", h.Login)
	mux.HandleFunc("GET /servers", h.Servers)
	mux.HandleFunc("GET /servers/{serverID}", h.ServerDetail)
	mux.HandleFunc("GET /applications", h.Applications)
	mux.HandleFunc("GET /partials/status", h.StatusPartial)
	mux.Handle("GET /static/", h.staticHTTP)
}

// Overview renders the main control-plane console page.
func (h *Handler) Overview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.overviewTmpl.ExecuteTemplate(w, "layout", OverviewViewModel{
		Title:     "Overview",
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "overview",
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Login renders the sign-in screen.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	errorMessage := ""
	if r.URL.Query().Get("error") == "invalid_credentials" {
		errorMessage = "Invalid email or password. Please try again."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.loginTmpl.ExecuteTemplate(w, "layout", OverviewViewModel{
		Title:     "Sign In",
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "overview",
		Error:     errorMessage,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Servers renders the managed servers inventory page.
func (h *Handler) Servers(w http.ResponseWriter, r *http.Request) {
	var list []ServerSummaryView
	if h.serverLister != nil {
		var err error
		list, err = h.serverLister.ListServers(r.Context(), r)
		if err != nil {
			switch {
			case errors.Is(err, ErrUnauthorized), errors.Is(err, auth.ErrUnauthenticated):
				http.Error(w, "authentication required", http.StatusUnauthorized)
			case errors.Is(err, ErrForbidden), errors.Is(err, auth.ErrForbidden):
				http.Error(w, "forbidden", http.StatusForbidden)
			default:
				http.Error(w, "failed to load servers", http.StatusInternalServerError)
			}
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.serversTmpl.ExecuteTemplate(w, "layout", ServersPageViewModel{
		Title:     "Servers",
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "servers",
		Servers:   list,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// ServerDetail renders the Phase 5 baseline dashboard for a single managed server.
func (h *Handler) ServerDetail(w http.ResponseWriter, r *http.Request) {
	if h.baselineProvider == nil {
		http.NotFound(w, r)
		return
	}

	serverID := r.PathValue("serverID")
	detail, err := h.baselineProvider.GetServerBaseline(r.Context(), r, serverID)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized), errors.Is(err, auth.ErrUnauthenticated):
			http.Error(w, "authentication required", http.StatusUnauthorized)
		case errors.Is(err, ErrForbidden), errors.Is(err, auth.ErrForbidden):
			http.Error(w, "forbidden", http.StatusForbidden)
		case errors.Is(err, ErrNotFound):
			http.NotFound(w, r)
		default:
			http.Error(w, "failed to load server baseline", http.StatusInternalServerError)
		}
		return
	}

	if detail.DockerLoopbackWarning == "" {
		detail.DockerLoopbackWarning = defaultDockerLoopbackWarning
	}
	if detail.AuthorizedKeyCount == 0 {
		detail.AuthorizedKeyCount = len(detail.SSHKeys)
	}

	title := "Server Baseline"
	if detail.Server.Name != "" {
		title = detail.Server.Name + " — Server Baseline"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.serverDetailTmpl.ExecuteTemplate(w, "layout", ServerDetailPageViewModel{
		Title:     title,
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "servers",
		Detail:    detail,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// StatusPartial renders an HTMX-compatible status badge partial.
func (h *Handler) StatusPartial(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.partialTmpl.ExecuteTemplate(w, "status_partial", OverviewViewModel{
		Env:    h.env,
		Status: "Online",
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}
