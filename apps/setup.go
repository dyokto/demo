package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// runSetup writes everything the other containers read at startup into
// $OUT (the shared "material" volume):
//
//   - omega's trust bundles, once omega is up: spiffe-bundle.json (SPIFFE
//     Trust Domain and Bundle format) and omega-x509-bundle.pem from omega's
//     SPIFFE bundle endpoint, for laissez, which the bundles service then
//     keeps current; omega-jwks.json (RFC 7517) from /v1/jwt/bundle,
//     for scripts/rotate.sh, which compares it with the keys after a rotation;
//   - a throwaway demo CA with server certificates for laissez's proxy
//     listener and for the fake GitHub;
//   - a GitHub App private key for laissez to sign App JWTs with;
//   - visado's Transaction Token signing key and its public JWK Set, which the
//     coder uses to verify the Txn-Token.
//
// The keys are generated on the first run and are for this demo only.
func runSetup() error {
	out := env("OUT", "/material")
	omega := env("OMEGA_URL", "https://omega.omega.local")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	client, err := fileClient(out, "setup")
	if err != nil {
		return err
	}
	if err := waitHealthy(client, omega+"/healthz", 90*time.Second); err != nil {
		return err
	}
	bundles, err := newBundleEndpoint(out, omega, omegaEndpointID)
	if err != nil {
		return err
	}
	if err := bundles.fetch(context.Background()); err != nil {
		return fmt.Errorf("SPIFFE bundle endpoint: %w", err)
	}
	jwks, err := get(client, omega+"/v1/jwt/bundle")
	if err != nil {
		return err
	}
	if err := write(out, "omega-jwks.json", jwks); err != nil {
		return err
	}

	// The keys below are read once by the services that use them. Setup runs
	// again whenever a service that depends on it starts (docker compose run
	// does that), so keep what an earlier run wrote.
	if _, err := os.Stat(filepath.Join(out, "visado-txn-jwks.json")); err == nil {
		log.Printf("refreshed omega trust bundles in %s; demo keys already there", out)
		return nil
	}
	ca, caKey, err := newCA()
	if err != nil {
		return err
	}
	if err := write(out, "demo-ca.pem", certPEM(ca)); err != nil {
		return err
	}
	for name, hosts := range map[string][]string{
		"laissez":    {"laissez"},
		"fakegithub": {"api.github.com", "github.com"},
	} {
		cert, key, err := newLeaf(ca, caKey, hosts)
		if err != nil {
			return err
		}
		if err := write(out, name+".pem", cert); err != nil {
			return err
		}
		if err := write(out, name+"-key.pem", key); err != nil {
			return err
		}
	}

	app, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	if err := write(out, "github-app.pem", pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(app)})); err != nil {
		return err
	}

	txn, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	priv, pub, err := ecJWK(txn, "txn-1")
	if err != nil {
		return err
	}
	if err := writeJSON(out, "visado-txn.jwk.json", priv); err != nil {
		return err
	}
	if err := writeJSON(out, "visado-txn-jwks.json", map[string]any{"keys": []any{pub}}); err != nil {
		return err
	}
	log.Printf("wrote demo keys and omega trust bundles to %s", out)
	return nil
}

func waitHealthy(client *http.Client, url string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s not healthy after %s", url, limit)
		}
		time.Sleep(time.Second)
	}
}

func get(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return body, nil
}

// write puts data in dir/name. The files are world-readable on purpose: the
// containers that read them run as different users, and nothing here is a
// secret outside this demo.
func write(dir, name string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, name), data, 0o644) //nolint:gosec // demo material
}

func writeJSON(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return write(dir, name, append(data, '\n'))
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "dyokto demo CA (throwaway)"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func newLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, hosts []string) (certPEMBytes, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), nil
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// ecJWK returns the private and public JWK (RFC 7517, RFC 7518 §6.2) of a
// P-256 key.
func ecJWK(k *ecdsa.PrivateKey, kid string) (priv, pub map[string]string, err error) {
	b64 := base64.RawURLEncoding.EncodeToString
	pt, err := k.PublicKey.Bytes() // uncompressed point: 0x04 || X || Y
	if err != nil {
		return nil, nil, err
	}
	d, err := k.Bytes()
	if err != nil {
		return nil, nil, err
	}
	pub = map[string]string{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
		"x": b64(pt[1:33]), "y": b64(pt[33:65]),
	}
	priv = map[string]string{"d": b64(d)}
	for k, v := range pub {
		priv[k] = v
	}
	return priv, pub, nil
}
