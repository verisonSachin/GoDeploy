package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

type testPKI struct {
	caCertPEM     string
	caPool        *x509.CertPool
	serverCert    tls.Certificate
	clientCertPEM string
	clientKeyPEM  string
	clientSerial  string
}

func generateTestPKI(t *testing.T) testPKI {
	t.Helper()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "GoDeploy Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	// Server certificate for 127.0.0.1 / localhost
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "control-plane"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTemplate, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}

	// Client mTLS certificate with multi-byte hex serial
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliSerial := big.NewInt(0x1a2b3c4d)
	cliTemplate := &x509.Certificate{
		SerialNumber: cliSerial,
		Subject:      pkix.Name{CommonName: "srv-mtls-1"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTemplate, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	cliCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}))
	cliKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}))

	return testPKI{
		caCertPEM:     caCertPEM,
		caPool:        caPool,
		serverCert:    srvCert,
		clientCertPEM: cliCertPEM,
		clientKeyPEM:  cliKeyPEM,
		clientSerial:  strings.ToLower(cliSerial.Text(16)),
	}
}

func TestClientMTLSAndControlPlaneEndpoints(t *testing.T) {
	pki := generateTestPKI(t)

	var seenHeaders http.Header
	var seenPaths []string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "missing verified client cert", http.StatusUnauthorized)
			return
		}
		seenHeaders = r.Header.Clone()
		seenPaths = append(seenPaths, r.URL.Path)

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/agent/v1/enroll":
			_ = json.NewEncoder(w).Encode(contracts.AgentEnrollResponse{
				ServerID:                 "srv-mtls-1",
				AgentID:                  "agent-1",
				HeartbeatIntervalSeconds: 15,
			})
		case "/agent/v1/heartbeat":
			_ = json.NewEncoder(w).Encode(contracts.AgentHeartbeatResponse{
				Status:     "ok",
				ServerTime: time.Now().UTC(),
			})
		case "/agent/v1/operations/poll":
			_ = json.NewEncoder(w).Encode(contracts.AgentPollResponse{
				Operation: &contracts.SignedOperationEnvelope{
					KeyID:     "k1",
					Signature: "sig",
					Envelope: contracts.OperationEnvelope{
						OperationID: "op-99",
						ServerID:    "srv-mtls-1",
						Type:        contracts.OpServerInspect,
					},
				},
			})
		case "/agent/v1/operations/op-99/result":
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientCAs:    pki.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		ControlPlaneURL: srv.URL,
		ServerID:        "srv-mtls-1",
		CACertPEM:       pki.caCertPEM,
		ClientCertPEM:   pki.clientCertPEM,
		ClientKeyPEM:    pki.clientKeyPEM,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.CertSerial() != pki.clientSerial {
		t.Fatalf("expected cert serial %q, got %q", pki.clientSerial, c.CertSerial())
	}

	ctx := context.Background()
	enrollResp, err := c.Enroll(ctx, contracts.AgentEnrollRequest{
		ServerID:        "srv-mtls-1",
		EnrollmentToken: "tok-1",
		PublicKeyPEM:    "pub",
	})
	if err != nil || enrollResp.AgentID != "agent-1" {
		t.Fatalf("Enroll failed: resp=%+v err=%v", enrollResp, err)
	}

	hbResp, err := c.Heartbeat(ctx, contracts.AgentHeartbeatRequest{ServerID: "srv-mtls-1"})
	if err != nil || hbResp.Status != "ok" {
		t.Fatalf("Heartbeat failed: resp=%+v err=%v", hbResp, err)
	}
	if seenHeaders.Get("X-GoDeploy-Server-ID") != "srv-mtls-1" {
		t.Fatalf("missing X-GoDeploy-Server-ID header: %q", seenHeaders.Get("X-GoDeploy-Server-ID"))
	}
	if seenHeaders.Get("X-GoDeploy-Cert-Serial") != pki.clientSerial {
		t.Fatalf("expected X-GoDeploy-Cert-Serial %q, got %q", pki.clientSerial, seenHeaders.Get("X-GoDeploy-Cert-Serial"))
	}

	pollResp, err := c.PollOperation(ctx, contracts.AgentPollRequest{ServerID: "srv-mtls-1", MaxWaitSeconds: 1})
	if err != nil || pollResp.Operation == nil || pollResp.Operation.Envelope.OperationID != "op-99" {
		t.Fatalf("PollOperation failed: resp=%+v err=%v", pollResp, err)
	}

	if err := c.ReportResult(ctx, "op-99", contracts.AgentResultRequest{
		Result: contracts.OperationResult{
			OperationID: "op-99",
			State:       contracts.JobStateSucceeded,
		},
	}); err != nil {
		t.Fatalf("ReportResult failed: %v", err)
	}

	expectedPaths := []string{
		"/agent/v1/enroll",
		"/agent/v1/heartbeat",
		"/agent/v1/operations/poll",
		"/agent/v1/operations/op-99/result",
	}
	if len(seenPaths) != len(expectedPaths) {
		t.Fatalf("expected %d requests, got %v", len(expectedPaths), seenPaths)
	}
	for i := range expectedPaths {
		if seenPaths[i] != expectedPaths[i] {
			t.Fatalf("path[%d] = %q, want %q", i, seenPaths[i], expectedPaths[i])
		}
	}
}

func TestClientAuthAndTransientErrorClassification(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
		}))
		c, err := NewClient(ClientConfig{
			ControlPlaneURL: srv.URL,
			ServerID:        "srv-1",
			HTTPClient:      srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		_, err = c.Heartbeat(context.Background(), contracts.AgentHeartbeatRequest{ServerID: "srv-1"})
		srv.Close()
		if !errors.Is(err, ErrAgentUnauthorized) {
			t.Fatalf("expected ErrAgentUnauthorized for HTTP %d, got %v", code, err)
		}
		if IsTransientError(err) {
			t.Fatalf("expected HTTP %d not to be transient", code)
		}
	}

	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv503.Close()

	c, err := NewClient(ClientConfig{
		ControlPlaneURL: srv503.URL,
		ServerID:        "srv-1",
		HTTPClient:      srv503.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = c.PollOperation(context.Background(), contracts.AgentPollRequest{ServerID: "srv-1"})
	if err == nil || errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("expected non-auth APIError, got %v", err)
	}
	if !IsTransientError(err) {
		t.Fatalf("expected 503 error to be transient, got %v", err)
	}
}

func TestClientDoesNotSendIdentityHeadersOverPlainHTTP(t *testing.T) {
	pki := generateTestPKI(t)
	var gotServerHeader, gotSerialHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotServerHeader = r.Header.Get("X-GoDeploy-Server-ID")
		gotSerialHeader = r.Header.Get("X-GoDeploy-Cert-Serial")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	c, err := NewClient(ClientConfig{
		ControlPlaneURL: srv.URL,
		ServerID:        "srv-1",
		ClientCertPEM:   pki.clientCertPEM,
		ClientKeyPEM:    pki.clientKeyPEM,
		HTTPClient:      srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.Heartbeat(context.Background(), contracts.AgentHeartbeatRequest{ServerID: "srv-1"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if gotServerHeader != "" || gotSerialHeader != "" {
		t.Fatalf("expected identity headers omitted over plain HTTP, got server=%q serial=%q", gotServerHeader, gotSerialHeader)
	}
}
