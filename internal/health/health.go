package health

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// DependencyCheck verifies readiness of an external dependency such as PostgreSQL.
type DependencyCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

// Response is the JSON payload returned by /healthz and /readyz.
type Response struct {
	Status  string            `json:"status"`
	Service string            `json:"service"`
	Version string            `json:"version"`
	Checks  map[string]string `json:"checks,omitempty"`
}

// Handler provides liveness (/healthz) and readiness (/readyz) HTTP handlers.
type Handler struct {
	service string
	version string
	timeout time.Duration
	checks  []DependencyCheck
}

// NewHandler constructs a health handler for the named service.
func NewHandler(service, version string, checks ...DependencyCheck) *Handler {
	if version == "" {
		version = "dev"
	}
	return &Handler{
		service: service,
		version: version,
		timeout: 2 * time.Second,
		checks:  checks,
	}
}

// Register attaches /healthz and /readyz routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.Liveness)
	mux.HandleFunc("GET /readyz", h.Readiness)
}

// Liveness reports whether the process is running.
func (h *Handler) Liveness(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Response{
		Status:  "ok",
		Service: h.service,
		Version: h.version,
	})
}

// Readiness runs registered dependency checks and returns 503 if any check fails.
func (h *Handler) Readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()

	statusCode := http.StatusOK
	overall := "ready"
	results := make(map[string]string, len(h.checks))

	for _, c := range h.checks {
		if c.Check == nil {
			continue
		}
		if err := c.Check(ctx); err != nil {
			statusCode = http.StatusServiceUnavailable
			overall = "not_ready"
			results[c.Name] = "failed: " + err.Error()
			continue
		}
		results[c.Name] = "ok"
	}

	writeJSON(w, statusCode, Response{
		Status:  overall,
		Service: h.service,
		Version: h.version,
		Checks:  results,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
