package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLivenessAndReadiness(t *testing.T) {
	mux := http.NewServeMux()
	h := NewHandler("godeploy-api", "0.1.0", DependencyCheck{
		Name: "postgres",
		Check: func(context.Context) error {
			return nil
		},
	})
	h.Register(mux)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /readyz, got %d", rec.Code)
	}

	var body Response
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode /readyz body: %v", err)
	}
	if body.Status != "ready" || body.Checks["postgres"] != "ok" {
		t.Fatalf("unexpected readiness response: %+v", body)
	}
}

func TestReadinessFailureReturns503(t *testing.T) {
	mux := http.NewServeMux()
	h := NewHandler("godeploy-api", "0.1.0", DependencyCheck{
		Name: "postgres",
		Check: func(context.Context) error {
			return errors.New("connection refused")
		},
	})
	h.Register(mux)

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on failing /readyz, got %d", rec.Code)
	}
}
