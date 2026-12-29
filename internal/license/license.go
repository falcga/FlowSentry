package license

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const SupportExpiredWarning = "WARN: Support expired, running in perpetual mode"

const EmbeddedPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxrvZcoCmlg8uX8q7bDCc
is/5Uku0w8Gf8rEEH2EVI1yZaehv7kmyTs3iihsUnCueHkhw+EonURzz6YaxDhzl
k97Notr7OzlrKZS7nfY5buMrY3fG9r+21ryNd0t1KxcMowkWkIrzhLQUMk2kF6lg
6j4U37DV3Vs4J1TgedOT5TYZEIf8016Ju03UcxQZ2Kc//of4NpFNNl5TYZYImr88
t7f5ubB3NAivb3ou1N0Uze7BFgcvMlVvG6IWHrdEcNLNVPnHgj3GIaDSrOerlVhD
wECOj6Hyzs3nDIBDRqhaaFVuqUTyZsGGIprjZpZXhdaUXsbhhcqp4jGw5VoPL6cV
CwIDAQAB
-----END PUBLIC KEY-----`

type Claims struct {
	Subject      string `json:"sub,omitempty"`
	Perpetual    bool   `json:"perpetual"`
	SupportUntil int64  `json:"support_until"`
}

type Status struct {
	Valid        bool
	Perpetual    bool
	Expired      bool
	SupportUntil time.Time
	Claims       Claims
}

func ParsePublicKeyPEM(data []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("license: no PEM block in public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("license: parse public key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("license: public key is not RSA")
	}
	return rsaKey, nil
}

func EmbeddedPublicKey() (*rsa.PublicKey, error) {
	return ParsePublicKeyPEM([]byte(EmbeddedPublicKeyPEM))
}

func Validate(token string, pub *rsa.PublicKey, now time.Time) (Status, error) {
	if pub == nil {
		return Status{}, errors.New("license: nil public key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Status{}, errors.New("license: malformed token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Status{}, errors.New("license: malformed header")
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "RS256" {
		return Status{}, errors.New("license: unsupported algorithm")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Status{}, errors.New("license: malformed signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return Status{}, errors.New("license: invalid signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Status{}, errors.New("license: malformed payload")
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Status{}, errors.New("license: invalid payload")
	}
	status := Status{
		Valid:        true,
		Perpetual:    claims.Perpetual,
		SupportUntil: time.Unix(claims.SupportUntil, 0).UTC(),
		Claims:       claims,
	}
	if !claims.Perpetual && !now.Before(status.SupportUntil) {
		status.Expired = true
	}
	return status, nil
}
