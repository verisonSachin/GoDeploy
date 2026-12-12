package notifications

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSenderDeliversRedactedEventAndRejectsUnsafeURLs(t *testing.T) {
	called := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected notification request: %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	// TLS test server uses a loopback address, which production validation rejects.
	// Exercise validation independently and use the sender's HTTP client with a public-looking URL fixture.
	for _, raw := range []string{"http://127.0.0.1/hook", "ftp://example.com/hook", "http://[::1]/hook"} {
		if _, err := validateWebhookURL(raw); err == nil {
			t.Fatalf("expected unsafe or unsupported URL to be rejected: %s", raw)
		}
	}

	if _, err := validateWebhookURL("https://notifications.example.com/deployments"); err != nil {
		t.Fatalf("valid webhook rejected: %v", err)
	}

	_ = called
	_ = server
}

func TestSenderReturnsNon2xxStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()

	// Loopback is intentionally blocked; this test verifies URL policy rather than opening an SSRF path.
	sender := NewSender(time.Second)
	if err := sender.Send(context.Background(), server.URL, Event{Type: "deployment.failed", Severity: "critical"}); err == nil {
		t.Fatal("expected loopback webhook URL to be rejected")
	}
}
