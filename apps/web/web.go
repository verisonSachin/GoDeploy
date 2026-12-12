package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"strings"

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
	UserEmail string
	OrgName   string
	Data      OverviewData
}

// OrchestratorStatusView summarizes live orchestrator/scheduler state for the dashboard.
type OrchestratorStatusView struct {
	Status             string
	WorkerID           string
	Mode               string
	Cycles             int64
	LastCycleAt        string
	QueuedCount        int
	RunningCount       int
	SucceededCount     int
	FailedCount        int
	ExternalReachable  bool
	ExternalURL        string
	ExternalWorkerID   string
	ExternalCycles     int64
	ExternalStatusText string
}

// OverviewData provides live workspace metrics and recent activity for the Overview page.
type OverviewData struct {
	Authenticated     bool
	UserEmail         string
	UserRole          string
	OrganizationID    string
	OrganizationName  string
	ProjectCount      int
	ServerCount       int
	ReadyServers      int
	ApplicationCount  int
	DeploymentCount   int
	SuccessDeploys    int
	OperationCount    int
	ActiveOperations  int
	DomainCount       int
	CertificateCount  int
	Orchestrator      OrchestratorStatusView
	RecentDeployments []DeploymentSummaryView
	RecentOperations  []OperationSummaryView
}

type OptionItem struct {
	ID    string
	Label string
}

type ApplicationSummaryView struct {
	ID               string
	OrganizationID   string
	ProjectID        string
	Name             string
	Slug             string
	Project          string
	ServerID         string
	ServerName       string
	Branch           string
	RepositoryURL    string
	BuildMode        string
	ImageRef         string
	ContainerPort    int
	HealthCheck      string
	PreDeployBackup  bool
	BackupSQLitePath string
	Domains          []string
	EnvironmentNames []string
}

type ApplicationsPageViewModel struct {
	Title          string
	Version        string
	Env            string
	Status         string
	ActiveNav      string
	OrgName        string
	UserEmail      string
	OrganizationID string
	Projects       []OptionItem
	Servers        []OptionItem
	Applications   []ApplicationSummaryView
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
	CPUCores        int
	MemoryBytes     int64
	DiskTotalBytes  int64
	DiskFreeBytes   int64
}

// SSHKeySummaryView displays public SSH key metadata without any secret material.
type SSHKeySummaryView struct {
	Username    string
	Fingerprint string
	Comment     string
	Verified    bool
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
	Domain             string
	Issuer             string
	Status             string
	Staging            bool
	ExpiresAt          string
	LastRenewalCheckAt string
	LastError          string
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
	Title          string
	Version        string
	Env            string
	Status         string
	ActiveNav      string
	OrgName        string
	UserEmail      string
	OrganizationID string
	Projects       []OptionItem
	Servers        []ServerSummaryView
}

// ServerDetailPageViewModel provides template data for GET /servers/{serverID}.
type ServerDetailPageViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	OrgName   string
	UserEmail string
	Detail    ServerDetailView
}

type DeploymentSummaryView struct {
	ID             string
	OrganizationID string
	ApplicationID  string
	AppName        string
	ServerName     string
	OperationID    string
	ImageRef       string
	PreviousImage  string
	State          string
	ErrorMessage   string
	CreatedAt      string
	CompletedAt    string
	CanRollback    bool
}

type DeploymentsPageViewModel struct {
	Title       string
	Version     string
	Env         string
	Status      string
	ActiveNav   string
	OrgName     string
	UserEmail   string
	Deployments []DeploymentSummaryView
}

type OperationSummaryView struct {
	ID             string
	OrganizationID string
	ServerID       string
	ServerName     string
	Type           string
	State          string
	Attempt        int
	MaxAttempts    int
	LeaseOwner     string
	ErrorCode      string
	ErrorMessage   string
	CreatedAt      string
	CompletedAt    string
	CanCancel      bool
}

type OperationsPageViewModel struct {
	Title        string
	Version      string
	Env          string
	Status       string
	ActiveNav    string
	OrgName      string
	UserEmail    string
	Orchestrator OrchestratorStatusView
	Operations   []OperationSummaryView
}

type DomainEntryView struct {
	Domain         string
	OrganizationID string
	ServerID       string
	ServerName     string
	Application    string
	UpstreamPort   int
	EnableHTTPS    bool
	CertStatus     string
	CertStaging    bool
	ExpiresAt      string
	LastError      string
}

type DomainsPageViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	OrgName   string
	UserEmail string
	Domains   []DomainEntryView
	Servers   []OptionItem
}

type AuditEventView struct {
	OccurredAt   string
	ActorRole    string
	Action       string
	ResourceType string
	ResourceID   string
	Outcome      string
	ErrorCode    string
	Summary      string
}

type AuditPageViewModel struct {
	Title     string
	Version   string
	Env       string
	Status    string
	ActiveNav string
	OrgName   string
	UserEmail string
	Events    []AuditEventView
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

// ConsoleProvider supplies rich workspace state for Overview, Deployments, Operations, Domains, and Audit pages.
type ConsoleProvider interface {
	GetOverview(ctx context.Context, r *http.Request) (OverviewData, error)
	GetApplicationOptions(ctx context.Context, r *http.Request) (orgID string, projects []OptionItem, servers []OptionItem, userEmail string, err error)
	ListDeployments(ctx context.Context, r *http.Request) ([]DeploymentSummaryView, string, error)
	ListOperations(ctx context.Context, r *http.Request) ([]OperationSummaryView, OrchestratorStatusView, string, error)
	ListDomains(ctx context.Context, r *http.Request) ([]DomainEntryView, []OptionItem, string, error)
	ListAuditEvents(ctx context.Context, r *http.Request) ([]AuditEventView, string, error)
	GetOrchestratorStatus(ctx context.Context, r *http.Request) (OrchestratorStatusView, error)
}

// Handler serves embedded Go HTML templates, HTMX partials, and static assets.
type Handler struct {
	overviewTmpl      *template.Template
	loginTmpl         *template.Template
	serversTmpl       *template.Template
	serverDetailTmpl  *template.Template
	applicationsTmpl  *template.Template
	deploymentsTmpl   *template.Template
	operationsTmpl    *template.Template
	domainsTmpl       *template.Template
	auditTmpl         *template.Template
	partialTmpl       *template.Template
	orchPartialTmpl   *template.Template
	staticHTTP        http.Handler
	version           string
	env               string
	serverLister      ServerLister
	baselineProvider  BaselineProvider
	applicationLister ApplicationLister
	consoleProvider   ConsoleProvider
}

// NewHandler parses embedded templates and prepares static asset serving.
func NewHandler(env, version string) (*Handler, error) {
	if version == "" {
		version = "dev"
	}
	parsePage := func(page string) (*template.Template, error) {
		return template.ParseFS(embeddedFS, "templates/layout.html", page)
	}
	overviewTmpl, err := parsePage("templates/overview.html")
	if err != nil {
		return nil, err
	}
	applicationsTmpl, err := parsePage("templates/applications.html")
	if err != nil {
		return nil, err
	}
	loginTmpl, err := parsePage("templates/login.html")
	if err != nil {
		return nil, err
	}
	serversTmpl, err := parsePage("templates/servers.html")
	if err != nil {
		return nil, err
	}
	serverDetailTmpl, err := parsePage("templates/server_detail.html")
	if err != nil {
		return nil, err
	}
	deploymentsTmpl, err := parsePage("templates/deployments.html")
	if err != nil {
		return nil, err
	}
	operationsTmpl, err := parsePage("templates/operations.html")
	if err != nil {
		return nil, err
	}
	domainsTmpl, err := parsePage("templates/domains.html")
	if err != nil {
		return nil, err
	}
	auditTmpl, err := parsePage("templates/audit.html")
	if err != nil {
		return nil, err
	}
	partialTmpl, err := template.ParseFS(embeddedFS, "templates/status_partial.html")
	if err != nil {
		return nil, err
	}
	orchPartialTmpl, err := template.ParseFS(embeddedFS, "templates/orchestrator_partial.html")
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
		deploymentsTmpl:  deploymentsTmpl,
		operationsTmpl:   operationsTmpl,
		domainsTmpl:      domainsTmpl,
		auditTmpl:        auditTmpl,
		partialTmpl:      partialTmpl,
		orchPartialTmpl:  orchPartialTmpl,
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

func (h *Handler) SetApplicationLister(lister ApplicationLister) {
	h.applicationLister = lister
}

// SetConsoleProvider configures live workspace data for dashboard, deployments, operations, domains, and audit views.
func (h *Handler) SetConsoleProvider(provider ConsoleProvider) {
	h.consoleProvider = provider
}

// Register attaches web console routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /", h.Overview)
	mux.HandleFunc("GET /login", h.Login)
	mux.HandleFunc("GET /servers", h.Servers)
	mux.HandleFunc("GET /servers/{serverID}", h.ServerDetail)
	mux.HandleFunc("GET /applications", h.Applications)
	mux.HandleFunc("GET /deployments", h.Deployments)
	mux.HandleFunc("GET /operations", h.Operations)
	mux.HandleFunc("GET /domains", h.Domains)
	mux.HandleFunc("GET /audit", h.Audit)
	mux.HandleFunc("GET /partials/status", h.StatusPartial)
	mux.HandleFunc("GET /partials/orchestrator", h.OrchestratorPartial)
	mux.Handle("GET /static/", h.staticHTTP)
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func (h *Handler) handleProviderError(w http.ResponseWriter, r *http.Request, err error, fallbackMsg string) {
	switch {
	case errors.Is(err, ErrUnauthorized), errors.Is(err, auth.ErrUnauthenticated):
		if wantsHTML(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.Error(w, "authentication required", http.StatusUnauthorized)
	case errors.Is(err, ErrForbidden), errors.Is(err, auth.ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, ErrNotFound):
		http.NotFound(w, r)
	default:
		http.Error(w, fallbackMsg, http.StatusInternalServerError)
	}
}

// Overview renders the main control-plane console page.
func (h *Handler) Overview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	var data OverviewData
	if h.consoleProvider != nil {
		var err error
		data, err = h.consoleProvider.GetOverview(r.Context(), r)
		if err != nil && !errors.Is(err, ErrUnauthorized) {
			http.Error(w, "failed to load overview", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.overviewTmpl.ExecuteTemplate(w, "layout", OverviewViewModel{
		Title:     "Overview",
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "overview",
		UserEmail: data.UserEmail,
		OrgName:   data.OrganizationName,
		Data:      data,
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

// Applications renders the application inventory and management page.
func (h *Handler) Applications(w http.ResponseWriter, r *http.Request) {
	var list []ApplicationSummaryView
	if h.applicationLister != nil {
		var err error
		list, err = h.applicationLister.ListApplications(r.Context(), r)
		if err != nil {
			h.handleProviderError(w, r, err, "failed to load applications")
			return
		}
	}
	var orgID, userEmail string
	var projects, servers []OptionItem
	if h.consoleProvider != nil {
		o, p, s, u, err := h.consoleProvider.GetApplicationOptions(r.Context(), r)
		if err == nil {
			orgID, projects, servers, userEmail = o, p, s, u
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.applicationsTmpl.ExecuteTemplate(w, "layout", ApplicationsPageViewModel{
		Title: "Applications", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "applications", UserEmail: userEmail, OrganizationID: orgID,
		Projects: projects, Servers: servers, Applications: list,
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
			h.handleProviderError(w, r, err, "failed to load servers")
			return
		}
	}
	var orgID, userEmail string
	var projects []OptionItem
	if h.consoleProvider != nil {
		o, p, _, u, err := h.consoleProvider.GetApplicationOptions(r.Context(), r)
		if err == nil {
			orgID, projects, userEmail = o, p, u
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.serversTmpl.ExecuteTemplate(w, "layout", ServersPageViewModel{
		Title:          "Servers",
		Version:        h.version,
		Env:            h.env,
		Status:         "Online",
		ActiveNav:      "servers",
		UserEmail:      userEmail,
		OrganizationID: orgID,
		Projects:       projects,
		Servers:        list,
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
		h.handleProviderError(w, r, err, "failed to load server baseline")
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

	var userEmail string
	if h.consoleProvider != nil {
		_, _, _, userEmail, _ = h.consoleProvider.GetApplicationOptions(r.Context(), r)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.serverDetailTmpl.ExecuteTemplate(w, "layout", ServerDetailPageViewModel{
		Title:     title,
		Version:   h.version,
		Env:       h.env,
		Status:    "Online",
		ActiveNav: "servers",
		UserEmail: userEmail,
		Detail:    detail,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Deployments renders workspace deployment history and rollback actions.
func (h *Handler) Deployments(w http.ResponseWriter, r *http.Request) {
	var list []DeploymentSummaryView
	var userEmail string
	if h.consoleProvider != nil {
		var err error
		list, userEmail, err = h.consoleProvider.ListDeployments(r.Context(), r)
		if err != nil {
			h.handleProviderError(w, r, err, "failed to load deployments")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.deploymentsTmpl.ExecuteTemplate(w, "layout", DeploymentsPageViewModel{
		Title: "Deployments", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "deployments", UserEmail: userEmail, Deployments: list,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Operations renders durable operations queue and live orchestrator observation.
func (h *Handler) Operations(w http.ResponseWriter, r *http.Request) {
	var ops []OperationSummaryView
	var orch OrchestratorStatusView
	var userEmail string
	if h.consoleProvider != nil {
		var err error
		ops, orch, userEmail, err = h.consoleProvider.ListOperations(r.Context(), r)
		if err != nil {
			h.handleProviderError(w, r, err, "failed to load operations")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.operationsTmpl.ExecuteTemplate(w, "layout", OperationsPageViewModel{
		Title: "Operations & Orchestrator", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "operations", UserEmail: userEmail, Orchestrator: orch, Operations: ops,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Domains renders workspace domains, Nginx sites, and TLS certificates.
func (h *Handler) Domains(w http.ResponseWriter, r *http.Request) {
	var domains []DomainEntryView
	var servers []OptionItem
	var userEmail string
	if h.consoleProvider != nil {
		var err error
		domains, servers, userEmail, err = h.consoleProvider.ListDomains(r.Context(), r)
		if err != nil {
			h.handleProviderError(w, r, err, "failed to load domains")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.domainsTmpl.ExecuteTemplate(w, "layout", DomainsPageViewModel{
		Title: "Domains & TLS", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "domains", UserEmail: userEmail, Domains: domains, Servers: servers,
	}); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}

// Audit renders the append-only redacted audit trail.
func (h *Handler) Audit(w http.ResponseWriter, r *http.Request) {
	var events []AuditEventView
	var userEmail string
	if h.consoleProvider != nil {
		var err error
		events, userEmail, err = h.consoleProvider.ListAuditEvents(r.Context(), r)
		if err != nil {
			h.handleProviderError(w, r, err, "failed to load audit trail")
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.auditTmpl.ExecuteTemplate(w, "layout", AuditPageViewModel{
		Title: "Activity / Audit", Version: h.version, Env: h.env, Status: "Online",
		ActiveNav: "audit", UserEmail: userEmail, Events: events,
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

// OrchestratorPartial renders a live-polling orchestrator status fragment.
func (h *Handler) OrchestratorPartial(w http.ResponseWriter, r *http.Request) {
	status := OrchestratorStatusView{Status: "standby"}
	if h.consoleProvider != nil {
		if got, err := h.consoleProvider.GetOrchestratorStatus(r.Context(), r); err == nil {
			status = got
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.orchPartialTmpl.ExecuteTemplate(w, "orchestrator_partial", status); err != nil {
		http.Error(w, "template render error", http.StatusInternalServerError)
	}
}
