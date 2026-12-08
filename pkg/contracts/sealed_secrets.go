package contracts

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SealedSecretBundle holds AES-256-GCM encrypted secrets sealed to a specific agent's P-256 public key.
type SealedSecretBundle struct {
	Algorithm          string `json:"algorithm"`
	EphemeralPubKeyPEM string `json:"ephemeral_pub_key_pem"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

const sealedSecretsDomainSep = "godeploy-sealed-secrets-p256-aes256gcm-v1"

// SealSecretsForAgent encrypts secrets using ephemeral ECDH P-256 + AES-256-GCM for the target agent public key.
func SealSecretsForAgent(agentPubKeyPEM string, secrets map[string]string) (*SealedSecretBundle, error) {
	if len(secrets) == 0 {
		return nil, errors.New("secrets map must not be empty")
	}
	recipientKey, err := parseECDSAP256PublicKey(agentPubKeyPEM)
	if err != nil {
		return nil, err
	}
	ephemPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral ECDH key: %w", err)
	}
	shared, err := ephemPriv.ECDH(recipientKey)
	if err != nil {
		return nil, fmt.Errorf("derive shared secret: %w", err)
	}
	aesKey := deriveSealedSecretKey(shared, ephemPriv.PublicKey().Bytes(), recipientKey.Bytes())

	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return nil, fmt.Errorf("marshal secrets: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(sealedSecretsDomainSep))

	ephemDER, err := x509.MarshalPKIXPublicKey(ephemPriv.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("marshal ephemeral public key: %w", err)
	}
	ephemPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ephemDER}))

	return &SealedSecretBundle{
		Algorithm:          "ECDH-P256-AES256GCM",
		EphemeralPubKeyPEM: ephemPEM,
		Nonce:              base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// UnsealSecretsForAgent decrypts a SealedSecretBundle using the agent's ECDSA P-256 private key.
func UnsealSecretsForAgent(agentPrivKeyPEM string, bundle *SealedSecretBundle) (map[string]string, error) {
	if bundle == nil {
		return nil, errors.New("sealed secret bundle is required")
	}
	if bundle.Algorithm != "" && bundle.Algorithm != "ECDH-P256-AES256GCM" {
		return nil, fmt.Errorf("unsupported sealed secrets algorithm %q", bundle.Algorithm)
	}
	agentPriv, recipientPub, err := parseECDSAP256PrivateKey(agentPrivKeyPEM)
	if err != nil {
		return nil, err
	}
	ephemPub, err := parseECDSAP256PublicKey(bundle.EphemeralPubKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral public key: %w", err)
	}
	shared, err := agentPriv.ECDH(ephemPub)
	if err != nil {
		return nil, fmt.Errorf("derive shared secret: %w", err)
	}
	aesKey := deriveSealedSecretKey(shared, ephemPub.Bytes(), recipientPub.Bytes())

	nonce, err := base64.StdEncoding.DecodeString(bundle.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(bundle.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(sealedSecretsDomainSep))
	if err != nil {
		return nil, fmt.Errorf("decrypt sealed secrets: %w", err)
	}
	var secrets map[string]string
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return nil, fmt.Errorf("decode unsealed secrets: %w", err)
	}
	return secrets, nil
}

func deriveSealedSecretKey(shared, ephemPubBytes, recipientPubBytes []byte) []byte {
	h := sha256.New()
	h.Write([]byte(sealedSecretsDomainSep))
	h.Write(shared)
	h.Write(ephemPubBytes)
	h.Write(recipientPubBytes)
	return h.Sum(nil)
}

func parseECDSAP256PublicKey(pubPEM string) (*ecdh.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pubPEM)))
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	ecPub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("agent public key must be ECDSA P-256")
	}
	return ecPub.ECDH()
}

func parseECDSAP256PrivateKey(privPEM string) (*ecdh.PrivateKey, *ecdh.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(privPEM)))
	if block == nil {
		return nil, nil, errors.New("invalid private key PEM")
	}
	var ecPriv *ecdsa.PrivateKey
	switch block.Type {
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse EC private key: %w", err)
		}
		ecPriv = k
	default:
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			if ecK, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
				ecPriv = ecK
			} else {
				return nil, nil, fmt.Errorf("parse private key: %w", err)
			}
		} else {
			var ok bool
			ecPriv, ok = k.(*ecdsa.PrivateKey)
			if !ok {
				return nil, nil, errors.New("agent private key must be ECDSA P-256")
			}
		}
	}
	ecdhPriv, err := ecPriv.ECDH()
	if err != nil {
		return nil, nil, fmt.Errorf("convert private key to ECDH: %w", err)
	}
	return ecdhPriv, ecdhPriv.PublicKey(), nil
}
