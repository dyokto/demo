package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signES256(t *testing.T, k *ecdsa.PrivateKey, hdr, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(hdr) + "." + enc(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func testKeys(t *testing.T) (*ecdsa.PrivateKey, map[string]*ecdsa.PublicKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := ecJWK(k, "txn-1")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "jwks.json")
	data, err := json.Marshal(map[string]any{"keys": []any{pub}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := loadJWKS(path)
	if err != nil {
		t.Fatal(err)
	}
	return k, keys
}

func TestVerifyTxnToken(t *testing.T) {
	k, keys := testKeys(t)
	other, _ := testKeys(t)
	hdr := map[string]any{"alg": "ES256", "typ": "txntoken+jwt", "kid": "txn-1"}
	good := map[string]any{"aud": "omega.local", "exp": time.Now().Add(time.Minute).Unix(), "sub": "x"}

	if _, err := verifyTxnToken(signES256(t, k, hdr, good), keys, "omega.local"); err != nil {
		t.Fatalf("valid token refused: %v", err)
	}

	expired := map[string]any{"aud": "omega.local", "exp": time.Now().Add(-time.Minute).Unix()}
	wrongAud := map[string]any{"aud": "other.example", "exp": time.Now().Add(time.Minute).Unix()}
	plainJWT := map[string]any{"alg": "ES256", "typ": "JWT", "kid": "txn-1"}
	unknownKid := map[string]any{"alg": "ES256", "typ": "txntoken+jwt", "kid": "nope"}
	for name, tok := range map[string]string{
		"missing":          "",
		"not a JWS":        "a.b",
		"expired":          signES256(t, k, hdr, expired),
		"wrong audience":   signES256(t, k, hdr, wrongAud),
		"not a txn token":  signES256(t, k, plainJWT, good),
		"unknown kid":      signES256(t, k, unknownKid, good),
		"signed elsewhere": signES256(t, other, hdr, good),
	} {
		if _, err := verifyTxnToken(tok, keys, "omega.local"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEgressTarget(t *testing.T) {
	for in, want := range map[string]string{
		"/github/dyokto/laissez": "https://api.github.com/repos/dyokto/laissez",
		"/web/example.com":       "https://example.com/",
	} {
		if got, ok := egressTarget(in); !ok || got != want {
			t.Errorf("%s: got %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"/admin", "/github/dyokto", "/web/a/b", "/"} {
		if got, ok := egressTarget(in); ok {
			t.Errorf("%s: mapped to %q", in, got)
		}
	}
}
