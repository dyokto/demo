package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// omegaEndpointID is the SPIFFE ID in omega's server certificate.
const omegaEndpointID = "spiffe://omega.local/omega"

// runPKI runs before omega. omega serves HTTPS with --require-auth, so every
// caller needs a client certificate before omega can issue it anything.
//
// It writes omega's CA into omega's data directory (--data-dir/ca, the files
// omega's disk CA reads at startup), so omega signs with it, and issues from
// that CA:
//
//   - omega's server certificate (DNS name omega.omega.local, its issuer
//     URL, and localhost for the published port). It is also an X.509-SVID
//     for omegaEndpointID, which is how the bundles service authenticates
//     omega's bundle endpoint (SPIFFE Federation §5.2.2, https_spiffe);
//   - a startup certificate for each workload and person. The planner and
//     the coder renew theirs from omega right away (self-renewal is what
//     omega allows under --require-auth); the others keep the one issued
//     here.
//
// Shortcut, for this demo only: in a deployment the CA key stays with omega,
// and workloads get their first SVID by attestation.
func runPKI() error {
	out := env("OUT", "/material")
	caDir := filepath.Join(env("OMEGA_DATA", "/var/lib/omega"), "ca")
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		return err
	}
	ca, caKey, err := loadOrCreateOmegaCA(caDir)
	if err != nil {
		return err
	}
	if err := write(out, "omega-ca.pem", certPEM(ca)); err != nil {
		return err
	}
	endpoint, err := url.Parse(omegaEndpointID)
	if err != nil {
		return err
	}
	server, serverKey, err := issue(ca, caKey, leaf{
		dns:  []string{"omega.omega.local", "localhost"},
		ips:  []net.IP{net.IPv4(127, 0, 0, 1)},
		uris: []*url.URL{endpoint},
	})
	if err != nil {
		return err
	}
	if err := writePair(out, "omega", server, serverKey); err != nil {
		return err
	}
	for name, id := range map[string]string{
		"portero":     "spiffe://omega.local/peps/portero",
		"visado":      "spiffe://omega.local/peps/visado",
		"laissez-pdp": "spiffe://omega.local/peps/laissez",
		"setup":       "spiffe://omega.local/demo/setup",
		"runner":      "spiffe://omega.local/demo/runner",
		"mustbreak":   "spiffe://omega.local/demo/mustbreak",
		"planner":     "spiffe://omega.local/agents/planner",
		"coder":       "spiffe://omega.local/agents/coder",
		"alice":       "spiffe://omega.local/humans/alice",
		"bob":         "spiffe://omega.local/humans/bob",
	} {
		u, err := url.Parse(id)
		if err != nil {
			return err
		}
		cert, key, err := issue(ca, caKey, leaf{uris: []*url.URL{u}})
		if err != nil {
			return err
		}
		if err := writePair(out, name, cert, key); err != nil {
			return err
		}
	}
	log.Printf("omega CA in %s; certificates in %s", caDir, out)
	return nil
}

// loadOrCreateOmegaCA reads ca.crt and ca.key from dir, or makes them. A
// rerun keeps the CA, because omega has already loaded it.
func loadOrCreateOmegaCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	crtPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if crtPEM, err := os.ReadFile(crtPath); err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, nil, err
		}
		return parseCA(crtPEM, keyPEM)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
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
		Subject:      pkix.Name{Organization: []string{"omega"}, CommonName: "omega demo CA (throwaway)"},
		NotBefore:    time.Now().Add(-time.Minute),
		// Outlives the omega-data volume between `make up` runs; the pki job
		// reissues the 24-hour leaves on every run.
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // a CA certificate
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func parseCA(crtPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode(crtPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, nil, errors.New("omega CA: bad PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("omega CA key is %T, not ECDSA", k)
	}
	return cert, key, nil
}

type leaf struct {
	dns  []string
	ips  []net.IP
	uris []*url.URL
}

// issue signs a 24-hour certificate for l, usable as a TLS client and server.
func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, l leaf) (certPEMBytes, keyPEM []byte, err error) {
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
		DNSNames:     l.dns,
		IPAddresses:  l.ips,
		URIs:         l.uris,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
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

func writePair(dir, name string, cert, key []byte) error {
	if err := write(dir, name+".pem", cert); err != nil {
		return err
	}
	return write(dir, name+"-key.pem", key)
}
