package servers

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/godeploy/godeploy/pkg/contracts"
)

const (
	defaultCACommonName = "GoDeploy Internal Control-Plane CA"
	defaultCAValidity   = 10 * 365 * 24 * time.Hour
	defaultCertTTL      = 365 * 24 * time.Hour
)

// InternalCA manages the control plane's root ECDSA P-256 certificate authority for agent mTLS
// and its Ed25519 keypair for signing operation envelopes.
type InternalCA struct {
	caCert       *x509.Certificate
	caCertPEM    string
	caKey        *ecdsa.PrivateKey
	signingKeyID string
	signingPub   ed25519.PublicKey
	signingPriv  ed25519.PrivateKey
}

// NewInternalCA generates a new ECDSA P-256 root CA and Ed25519 operation-signing keypair.
func NewInternalCA(commonName string, validity time.Duration) (*InternalCA, error) {
	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = defaultCACommonName
	}
	if validity < 0 {
		return nil, errors.New("ca validity must not be negative")
	}
	if validity == 0 {
		validity = defaultCAValidity
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}

	serial, err := generateSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("generate ca serial: %w", err)
	}

	now := time.Now().UTC()
	ski, err := subjectKeyID(&caKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("compute ca subject key id: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"GoDeploy Control Plane"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create ca certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated ca certificate: %w", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 signing key: %w", err)
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return &InternalCA{
		caCert:       cert,
		caCertPEM:    certPEM,
		caKey:        caKey,
		signingKeyID: deriveSigningKeyID(pub),
		signingPub:   pub,
		signingPriv:  priv,
	}, nil
}

// LoadInternalCA reconstructs an InternalCA from persisted PEM-encoded CA and signing keys.
func LoadInternalCA(caCertPEM, caKeyPEM, signingKeyID, signingKeyPEM string) (*InternalCA, error) {
	certBlock, _ := pem.Decode([]byte(caCertPEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("invalid ca certificate PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA certificate")
	}

	caKey, err := parseECDSAPrivateKeyPEM(caKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse ca private key: %w", err)
	}
	if !caKey.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("ca private key does not match ca certificate public key")
	}

	signingPriv, err := parseEd25519PrivateKeyPEM(signingKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse signing private key: %w", err)
	}
	signingPub, ok := signingPriv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing key is not ed25519")
	}

	keyID := strings.TrimSpace(signingKeyID)
	if keyID == "" {
		keyID = deriveSigningKeyID(signingPub)
	}

	normalizedCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return &InternalCA{
		caCert:       cert,
		caCertPEM:    normalizedCertPEM,
		caKey:        caKey,
		signingKeyID: keyID,
		signingPub:   signingPub,
		signingPriv:  signingPriv,
	}, nil
}

// ExportBundle returns the PEM-encoded CA certificate, CA private key, signing key ID, and Ed25519 private key.
// Callers must encrypt private keys before persisting at rest.
func (ca *InternalCA) ExportBundle() (caCertPEM, caKeyPEM, signingKeyID, signingKeyPEM string, err error) {
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(ca.caKey)
	if err != nil {
		return "", "", "", "", fmt.Errorf("marshal ca key: %w", err)
	}
	signingKeyDER, err := x509.MarshalPKCS8PrivateKey(ca.signingPriv)
	if err != nil {
		return "", "", "", "", fmt.Errorf("marshal signing key: %w", err)
	}
	return ca.caCertPEM,
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER})),
		ca.signingKeyID,
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: signingKeyDER})),
		nil
}

// CACertPEM returns the PEM-encoded root CA certificate.
func (ca *InternalCA) CACertPEM() string {
	return ca.caCertPEM
}

// CACert returns the parsed root CA X.509 certificate.
func (ca *InternalCA) CACert() *x509.Certificate {
	return ca.caCert
}

// CertPool returns a CertPool trusting only this InternalCA root certificate.
func (ca *InternalCA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.caCert)
	return pool
}

// KeyID returns the identifier of the active Ed25519 operation-signing key.
func (ca *InternalCA) KeyID() string {
	return ca.signingKeyID
}

// SigningPubKey returns a copy of the control plane's Ed25519 operation-signing public key.
func (ca *InternalCA) SigningPubKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(ca.signingPub))
	copy(out, ca.signingPub)
	return out
}

// SigningPubKeyBase64 returns the standard base64-encoded Ed25519 operation-signing public key.
func (ca *InternalCA) SigningPubKeyBase64() string {
	return base64.StdEncoding.EncodeToString(ca.signingPub)
}

// IssueServerCertificate issues a unique mTLS client certificate bound to serverID.
func (ca *InternalCA) IssueServerCertificate(serverID, clientPubKeyPEM string, ttl time.Duration) (certPEM string, serialHex string, err error) {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return "", "", errors.New("server_id is required")
	}
	if ttl < 0 {
		return "", "", errors.New("certificate ttl must not be negative")
	}
	if ttl == 0 {
		ttl = defaultCertTTL
	}

	clientPub, err := parsePublicKeyPEM(clientPubKeyPEM)
	if err != nil {
		return "", "", fmt.Errorf("parse client public key: %w", err)
	}

	serial, err := generateSerialNumber()
	if err != nil {
		return "", "", fmt.Errorf("generate certificate serial: %w", err)
	}

	ski, err := subjectKeyID(clientPub)
	if err != nil {
		return "", "", fmt.Errorf("compute client subject key id: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   serverID,
			Organization: []string{"GoDeploy Managed Server"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, clientPub, ca.caKey)
	if err != nil {
		return "", "", fmt.Errorf("sign client certificate: %w", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(pemBytes), strings.ToLower(serial.Text(16)), nil
}

// VerifyClientCert verifies cert against this CA, its validity window at now, and client-auth usage.
func (ca *InternalCA) VerifyClientCert(cert *x509.Certificate, now time.Time) (serverID string, serialHex string, err error) {
	if cert == nil {
		return "", "", errors.New("client certificate is required")
	}
	if cert.IsCA {
		return "", "", errors.New("CA certificate cannot be used as client identity")
	}
	if strings.TrimSpace(cert.Subject.CommonName) == "" {
		return "", "", errors.New("client certificate missing CommonName server_id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	opts := x509.VerifyOptions{
		Roots:       ca.CertPool(),
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return "", "", fmt.Errorf("verify client certificate: %w", err)
	}

	return cert.Subject.CommonName, strings.ToLower(cert.SerialNumber.Text(16)), nil
}

// SignEnvelope signs env using the control plane's Ed25519 operation-signing key.
func (ca *InternalCA) SignEnvelope(env contracts.OperationEnvelope) (contracts.SignedOperationEnvelope, error) {
	return contracts.SignOperationEnvelope(env, ca.signingKeyID, ca.signingPriv)
}

func generateSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for range 16 {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
	return nil, errors.New("failed to generate positive certificate serial")
}

func subjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:20], nil
}

func deriveSigningKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "cp-key-" + hex.EncodeToString(sum[:8])
}

func parsePublicKeyPEM(pubPEM string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pubPEM)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported public key PEM type %q", block.Type)
	}
}

func parseECDSAPrivateKeyPEM(keyPEM string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(keyPEM)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	if block.Type == "EC PRIVATE KEY" {
		return x509.ParseECPrivateKey(block.Bytes)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ECDSA")
	}
	return ecKey, nil
}

func parseEd25519PrivateKeyPEM(keyPEM string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(keyPEM)))
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	edKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not Ed25519")
	}
	return edKey, nil
}
