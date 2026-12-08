package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const (
	defaultRequestTimeout = 30 * time.Second
	maxResponseBodyBytes  = 1 << 20
)

// ErrAgentUnauthorized indicates permanent authentication or certificate revocation rejection (HTTP 401/403).
var ErrAgentUnauthorized = errors.New("agent unauthorized or revoked")

// APIError represents an unexpected non-2xx HTTP status returned by the control plane.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("control plane returned status %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("control plane returned status %d", e.StatusCode)
}

// IsTransientError reports whether err is a transient network or 5xx/429 error eligible for retry/backoff.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrAgentUnauthorized) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= 500 || apiErr.StatusCode == http.StatusTooManyRequests
	}
	return true
}

// ClientConfig configures the authenticated, TLS-pinned control-plane client.
type ClientConfig struct {
	ControlPlaneURL string
	ServerID        string
	CACertPEM       string
	ClientCertPEM   string
	ClientKeyPEM    string
	HTTPClient      *http.Client
	RequestTimeout  time.Duration
}

// Client communicates with the GoDeploy control plane over authenticated TLS/mTLS.
type Client struct {
	baseURL    *url.URL
	serverID   string
	certSerial string
	httpClient *http.Client
}

// NewClient validates cfg and builds a control-plane client with pinned CA trust and optional mTLS credentials.
func NewClient(cfg ClientConfig) (*Client, error) {
	rawURL := strings.TrimSpace(cfg.ControlPlaneURL)
	if rawURL == "" {
		return nil, errors.New("control_plane_url is required")
	}
	parsedURL, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid control_plane_url: %w", err)
	}
	if parsedURL.Scheme != "https" && parsedURL.Scheme != "http" {
		return nil, fmt.Errorf("unsupported control_plane_url scheme %q", parsedURL.Scheme)
	}
	if parsedURL.Host == "" {
		return nil, errors.New("control_plane_url host is required")
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if strings.TrimSpace(cfg.CACertPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(cfg.CACertPEM)) {
			return nil, errors.New("failed to parse ca_cert_pem")
		}
		tlsCfg.RootCAs = pool
	}

	var certSerial string
	hasCert := strings.TrimSpace(cfg.ClientCertPEM) != ""
	hasKey := strings.TrimSpace(cfg.ClientKeyPEM) != ""
	if hasCert != hasKey {
		return nil, errors.New("client_cert_pem and client_key_pem must both be provided")
	}
	if hasCert && hasKey {
		pair, err := tls.X509KeyPair([]byte(cfg.ClientCertPEM), []byte(cfg.ClientKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("load client mTLS keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
		certSerial = extractLeafSerial(pair)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.RequestTimeout
		if timeout <= 0 {
			timeout = defaultRequestTimeout
		}
		httpClient = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
	} else if certSerial == "" {
		if tr, ok := httpClient.Transport.(*http.Transport); ok && tr != nil && tr.TLSClientConfig != nil {
			if len(tr.TLSClientConfig.Certificates) > 0 {
				certSerial = extractLeafSerial(tr.TLSClientConfig.Certificates[0])
			}
		}
	}

	return &Client{
		baseURL:    parsedURL,
		serverID:   strings.TrimSpace(cfg.ServerID),
		certSerial: certSerial,
		httpClient: httpClient,
	}, nil
}

// CertSerial returns the lowercase hex serial number of the configured client leaf certificate, if any.
func (c *Client) CertSerial() string {
	return c.certSerial
}

// Enroll exchanges a one-time enrollment token for a server-scoped mTLS certificate.
func (c *Client) Enroll(ctx context.Context, req contracts.AgentEnrollRequest) (contracts.AgentEnrollResponse, error) {
	var resp contracts.AgentEnrollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/enroll", req, &resp); err != nil {
		return contracts.AgentEnrollResponse{}, err
	}
	return resp, nil
}

// Heartbeat reports host health, resource telemetry, and last applied operation state.
func (c *Client) Heartbeat(ctx context.Context, req contracts.AgentHeartbeatRequest) (contracts.AgentHeartbeatResponse, error) {
	var resp contracts.AgentHeartbeatResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/heartbeat", req, &resp); err != nil {
		return contracts.AgentHeartbeatResponse{}, err
	}
	return resp, nil
}

// PollOperation polls the control plane for the next signed operation assigned to this server.
func (c *Client) PollOperation(ctx context.Context, req contracts.AgentPollRequest) (contracts.AgentPollResponse, error) {
	var resp contracts.AgentPollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/agent/v1/operations/poll", req, &resp); err != nil {
		return contracts.AgentPollResponse{}, err
	}
	return resp, nil
}

// ReportResult posts an operation's terminal outcome alongside buffered log chunks and progress events.
func (c *Client) ReportResult(ctx context.Context, opID string, req contracts.AgentResultRequest) error {
	opID = strings.TrimSpace(opID)
	if opID == "" {
		return errors.New("operation_id is required")
	}
	path := "/agent/v1/operations/" + url.PathEscape(opID) + "/result"
	return c.doJSON(ctx, http.MethodPost, path, req, nil)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	endpoint := c.baseURL.String() + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if c.baseURL.Scheme == "https" {
		if c.serverID != "" {
			req.Header.Set("X-GoDeploy-Server-ID", c.serverID)
		}
		if c.certSerial != "" {
			req.Header.Set("X-GoDeploy-Cert-Serial", c.certSerial)
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: status %d", ErrAgentUnauthorized, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func extractLeafSerial(cert tls.Certificate) string {
	if cert.Leaf != nil && cert.Leaf.SerialNumber != nil {
		return strings.ToLower(cert.Leaf.SerialNumber.Text(16))
	}
	if len(cert.Certificate) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.SerialNumber == nil {
		return ""
	}
	return strings.ToLower(leaf.SerialNumber.Text(16))
}
