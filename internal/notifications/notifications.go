package notifications

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var ErrInvalidWebhookURL = fmt.Errorf("invalid notification webhook URL")

type Event struct {
	Type        string    `json:"type"`
	Severity    string    `json:"severity"`
	Resource    string    `json:"resource"`
	ResourceID  string    `json:"resource_id"`
	OperationID string    `json:"operation_id,omitempty"`
	Message     string    `json:"message"`
	OccurredAt  time.Time `json:"occurred_at"`
}

type Sender struct {
	client *http.Client
}

func NewSender(timeout time.Duration) *Sender {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Sender{client: &http.Client{Timeout: timeout}}
}

func validateWebhookURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return nil, ErrInvalidWebhookURL
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, ErrInvalidWebhookURL
	}
	if u.User != nil {
		return nil, ErrInvalidWebhookURL
	}
	ip := net.ParseIP(u.Hostname())
	if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified()) {
		return nil, ErrInvalidWebhookURL
	}
	return u, nil
}

func (s *Sender) Send(ctx context.Context, webhookURL string, event Event) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("notification sender is not initialized")
	}
	u, err := validateWebhookURL(webhookURL)
	if err != nil {
		return err
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "GoDeploy-Notifications/1")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notification webhook returned status %d", resp.StatusCode)
	}
	return nil
}
