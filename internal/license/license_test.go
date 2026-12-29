package license

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signToken(t *testing.T, key *rsa.PrivateKey, claims Claims) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	input := header + "." + payload
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestValidateTokens(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0).UTC()

	t.Run("valid", func(t *testing.T) {
		token := signToken(t, key, Claims{Subject: "soc", SupportUntil: now.Add(24 * time.Hour).Unix()})
		st, err := Validate(token, &key.PublicKey, now)
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
		if !st.Valid || st.Expired || st.Perpetual {
			t.Fatalf("unexpected status: %+v", st)
		}
	})

	t.Run("support expired keeps running", func(t *testing.T) {
		token := signToken(t, key, Claims{Subject: "soc", SupportUntil: now.Add(-time.Hour).Unix()})
		st, err := Validate(token, &key.PublicKey, now)
		if err != nil {
			t.Fatalf("Validate() error = %v", err)
		}
		if !st.Valid || !st.Expired {
			t.Fatalf("status = %+v, want valid and expired", st)
		}
	})

	t.Run("perpetual flag", func(t *testing.T) {
		token := signToken(t, key, Claims{Perpetual: true, SupportUntil: now.Add(-time.Hour).Unix()})
		st, err := Validate(token, &key.PublicKey, now)
		if err != nil || !st.Valid || !st.Perpetual || st.Expired {
			t.Fatalf("status = %+v, err = %v", st, err)
		}
	})

	t.Run("bad signature", func(t *testing.T) {
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		token := signToken(t, other, Claims{Subject: "soc", SupportUntil: now.Add(time.Hour).Unix()})
		if _, err := Validate(token, &key.PublicKey, now); err == nil {
			t.Fatal("Validate() expected error for bad signature")
		}
	})

	t.Run("malformed and wrong alg", func(t *testing.T) {
		if _, err := Validate("not-a-jwt", &key.PublicKey, now); err == nil {
			t.Fatal("malformed token should fail")
		}
		badHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
		if _, err := Validate(badHeader+"."+payload+".x", &key.PublicKey, now); err == nil {
			t.Fatal("alg=none should fail")
		}
	})
}

func TestEmbeddedPublicKey(t *testing.T) {
	key, err := EmbeddedPublicKey()
	if err != nil || key == nil || key.N.BitLen() != 2048 {
		t.Fatalf("EmbeddedPublicKey() = %v, %v", key, err)
	}
	if _, err := ParsePublicKeyPEM([]byte("garbage")); err == nil {
		t.Fatal("ParsePublicKeyPEM() expected error")
	}
}
