package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// dpopKey is the planner's DPoP key (RFC 9449). omega binds the delegated
// token it issues to this key, and visado checks a proof made with it on
// every call to the coder.
type dpopKey struct {
	priv *ecdsa.PrivateKey
	jwk  map[string]string
}

func newDPoPKey() (*dpopKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return &dpopKey{priv: priv, jwk: map[string]string{
		"kty": "EC", "crv": "P-256", "x": b64(pub[1:33]), "y": b64(pub[33:]),
	}}, nil
}

// proof signs a DPoP proof JWT for method and url (RFC 9449 §4.2). With an
// access token it also carries ath, the hash of that token.
func (k *dpopKey) proof(method, url, accessToken string) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	claims := map[string]any{
		"jti": b64(jti),
		"htm": method,
		"htu": url,
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = b64(sum[:])
	}
	header, err := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.jwk})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign dpop proof: %w", err)
	}
	return input + "." + b64(append(pad32(r), pad32(s)...)), nil
}

func pad32(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }
