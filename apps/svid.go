package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// svidSource holds a workload's X.509-SVID. It starts from the certificate
// the pki job issued, renews it from omega at once (POST /v1/svid; under
// --require-auth omega issues a caller an SVID for its own SPIFFE ID only),
// and again once half its lifetime has passed.
type svidSource struct {
	omega string
	id    string
	roots *x509.CertPool

	mu   sync.Mutex
	cert tls.Certificate
}

func newSVIDSource(ctx context.Context, omegaURL, id, certFile, keyFile, caFile string) (*svidSource, error) {
	roots, err := loadRoots([]string{caFile})
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	s := &svidSource{omega: omegaURL, id: id, roots: roots, cert: cert}
	if err := s.renew(ctx); err != nil {
		return nil, fmt.Errorf("renew %s from omega: %w", id, err)
	}
	return s, nil
}

// current returns the SVID, renewing it first when half its lifetime is gone.
func (s *svidSource) current(ctx context.Context) (tls.Certificate, error) {
	s.mu.Lock()
	leaf := s.cert.Leaf
	s.mu.Unlock()
	if time.Now().After(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)) {
		if err := s.renew(ctx); err != nil {
			return tls.Certificate{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cert, nil
}

// renew sends omega a CSR for a new key over mTLS with the SVID held now.
func (s *svidSource) renew(ctx context.Context) error {
	s.mu.Lock()
	old := s.cert
	s.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{
		"spiffe_id": s.id,
		"csr":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	if err != nil {
		return err
	}
	client := mtlsClient(s.roots, func() (tls.Certificate, error) { return old, nil })
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.omega+"/v1/svid", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		SVID string `json:"svid"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil || out.SVID == "" {
		return fmt.Errorf("POST /v1/svid: status %d: %s", resp.StatusCode, raw)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair([]byte(out.SVID), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	if err != nil {
		return err
	}
	if cert.Leaf == nil {
		return errors.New("omega returned no certificate")
	}
	s.mu.Lock()
	s.cert = cert
	s.mu.Unlock()
	return nil
}

// client is an HTTP client for omega that presents the current SVID.
func (s *svidSource) client() *http.Client {
	return mtlsClient(s.roots, func() (tls.Certificate, error) { return s.current(context.Background()) })
}

func mtlsClient(roots *x509.CertPool, cert func() (tls.Certificate, error)) *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				c, err := cert()
				return &c, err
			},
		}},
	}
}

// fileClient is an HTTP client for omega that presents the certificate in
// dir/name.pem, for callers that keep the one the pki job issued.
func fileClient(dir, name string) (*http.Client, error) {
	roots, err := loadRoots([]string{dir + "/omega-ca.pem"})
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(dir+"/"+name+".pem", dir+"/"+name+"-key.pem")
	if err != nil {
		return nil, err
	}
	return mtlsClient(roots, func() (tls.Certificate, error) { return cert, nil }), nil
}

// runToken prints a JWT-SVID for a person, asked for over mTLS with the
// person's own certificate: demoapp token alice [audience].
func runToken(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: demoapp token PERSON [AUDIENCE]")
	}
	audience := "http://planner.omega.local"
	if len(args) > 1 {
		audience = args[1]
	}
	client, err := fileClient(env("MATERIAL", "/material"), args[0])
	if err != nil {
		return err
	}
	_, token, err := mintJWTSVID(context.Background(), client, env("OMEGA_URL", "https://omega.omega.local"),
		"spiffe://omega.local/humans/"+args[0], audience)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, token)
	return err
}
