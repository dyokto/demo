package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// runCoder is the agent that does the work. It sits behind Envoy's mesh
// listener, so every request it sees was allowed by visado and carries a
// Transaction Token (draft-ietf-oauth-transaction-tokens-11) that visado
// signed. The coder trusts that token and nothing else about the caller.
//
// To do the work it calls GitHub, through laissez, presenting its own
// X.509-SVID from the omega agent. It holds no GitHub credential: laissez
// mints one for it.
//
//	GET /github/{owner}/{repo}   https://api.github.com/repos/{owner}/{repo}
//	GET /web/{host}              https://{host}/
func runCoder() error {
	material := env("MATERIAL", "/material")
	svid, err := newSVIDSource(context.Background(), env("OMEGA_URL", "https://omega.omega.local"),
		env("CODER_ID", "spiffe://omega.local/agents/coder"),
		material+"/coder.pem", material+"/coder-key.pem", material+"/omega-ca.pem")
	if err != nil {
		return err
	}
	trustDomain := env("TRUST_DOMAIN", "omega.local")
	keys, err := loadJWKS(env("TXN_JWKS", "/material/visado-txn-jwks.json"))
	if err != nil {
		return err
	}
	// laissez writes its CA certificate when it starts, which may be after
	// the coder does, so the roots are read per request.
	rootFiles := strings.Split(env("EGRESS_ROOTS", "/material/demo-ca.pem,/laissez-ca/laissez-ca.pem"), ",")
	proxy, err := url.Parse(env("LAISSEZ_URL", "https://laissez:8443"))
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Demo-Hop", "coder")
		txn, err := verifyTxnToken(r.Header.Get("Txn-Token"), keys, trustDomain)
		if err != nil {
			reply(w, http.StatusUnauthorized, map[string]any{"error": "txn_token: " + err.Error()})
			return
		}
		target, ok := egressTarget(r.URL.Path)
		if !ok {
			reply(w, http.StatusNotFound, map[string]any{"error": "no such task", "txn_token": txn})
			return
		}
		roots, err := loadRoots(rootFiles)
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		cert, err := svid.current(r.Context())
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		out := map[string]any{"txn_token": txn, "egress_url": target}
		resp, err := egressClient(proxy, cert, roots).Get(target)
		if err != nil {
			// Go reports a refused CONNECT with the proxy's status text
			// ("Forbidden", "Proxy Authentication Required") as the error.
			if msg := err.Error(); strings.HasSuffix(msg, ": Forbidden") ||
				strings.HasSuffix(msg, ": Proxy Authentication Required") {
				out["denied_by"] = "laissez"
				out["error"] = err.Error()
				reply(w, http.StatusForbidden, out)
				return
			}
			out["error"] = err.Error()
			reply(w, http.StatusBadGateway, out)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		var parsed any
		if json.Unmarshal(body, &parsed) == nil {
			out["github"] = parsed
		} else {
			out["github"] = string(body)
		}
		reply(w, resp.StatusCode, out)
	})
	return serve(env("LISTEN", ":8080"), mux)
}

// egressClient sends requests through laissez at proxy with the X.509-SVID
// cert.
func egressClient(proxy *url.URL, cert tls.Certificate, roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxy),
			// Used for the TLS session to laissez, where the X.509-SVID is
			// the client certificate, and for the session inside the tunnel,
			// which laissez terminates with its own CA.
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      roots,
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
}

func loadRoots(files []string) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	for _, f := range files {
		pemBytes, err := os.ReadFile(f) //nolint:gosec // operator-supplied path
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%s: no certificates", f)
		}
	}
	return roots, nil
}

func egressTarget(p string) (string, bool) {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	switch {
	case len(parts) == 3 && parts[0] == "github":
		return "https://api.github.com/repos/" + url.PathEscape(parts[1]) + "/" + url.PathEscape(parts[2]), true
	case len(parts) == 2 && parts[0] == "web":
		return "https://" + url.PathEscape(parts[1]) + "/", true
	}
	return "", false
}

// loadJWKS reads the P-256 keys of a JWK Set (RFC 7517 §5) by kid.
func loadJWKS(path string) (map[string]*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct{ Kty, Crv, Kid, X, Y string } `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return nil, fmt.Errorf("%s: bad key %q", path, k.Kid)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, fmt.Errorf("%s: key %q: %w", path, k.Kid, err)
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no P-256 keys", path)
	}
	return keys, nil
}

// verifyTxnToken checks an ES256 Transaction Token
// (draft-ietf-oauth-transaction-tokens-11 §7): JOSE typ txntoken+jwt, a
// signature by one of keys, aud equal to the trust domain, and exp in the
// future. It returns the claims.
func verifyTxnToken(token string, keys map[string]*ecdsa.PublicKey, aud string) (map[string]any, error) {
	if token == "" {
		return nil, errors.New("missing")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWS")
	}
	var hdr struct{ Alg, Typ, Kid string }
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "ES256" || !strings.EqualFold(hdr.Typ, "txntoken+jwt") {
		return nil, fmt.Errorf("unexpected header alg=%q typ=%q", hdr.Alg, hdr.Typ)
	}
	key, ok := keys[hdr.Kid]
	if !ok {
		return nil, fmt.Errorf("unknown kid %q", hdr.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("bad signature")
	}
	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return nil, err
	}
	if !audContains(claims["aud"], aud) {
		return nil, fmt.Errorf("aud %v is not %q", claims["aud"], aud)
	}
	exp, ok := claims["exp"].(float64)
	if !ok || time.Now().Unix() >= int64(exp) {
		return nil, errors.New("expired or no exp")
	}
	return claims, nil
}

func audContains(v any, want string) bool {
	switch a := v.(type) {
	case string:
		return a == want
	case []any:
		for _, e := range a {
			if e == want {
				return true
			}
		}
	}
	return false
}

func decodeSegment(seg string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
