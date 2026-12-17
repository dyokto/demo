package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Files the bundle endpoint client writes into the material volume. laissez
// re-reads both (laissez v0.3.0, [[trust_domain]]).
const (
	spiffeBundleFile = "spiffe-bundle.json"
	x509BundleFile   = "omega-x509-bundle.pem"
)

// defaultBundleRefresh is the poll interval when the bundle has no
// spiffe_refresh_hint (SPIFFE Federation §4.1 recommends five minutes).
const defaultBundleRefresh = 5 * time.Minute

// spiffeBundle is a SPIFFE bundle (SPIFFE Trust Domain and Bundle §4) as
// omega served it, with what this client uses read out of it.
type spiffeBundle struct {
	raw         []byte
	sequence    uint64
	hasSequence bool
	refreshHint time.Duration
	roots       []*x509.Certificate
}

// parseSPIFFEBundle reads a SPIFFE bundle. keys must be present (§4.1.3);
// a JWK without `use` or with a use other than x509-svid is skipped here
// (§4.2.2), since only the X.509 authorities are needed to write the PEM
// file and to check omega's server certificate. Each x509-svid entry
// carries its CA in the first x5c value (X.509-SVID §6.2).
func parseSPIFFEBundle(data []byte) (*spiffeBundle, error) {
	var doc struct {
		Sequence    *uint64 `json:"spiffe_sequence"`
		RefreshHint *int64  `json:"spiffe_refresh_hint"`
		Keys        *[]struct {
			Kty string   `json:"kty"`
			Use string   `json:"use"`
			X5c []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("SPIFFE bundle: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New("SPIFFE bundle: no keys member")
	}
	b := &spiffeBundle{raw: data}
	if doc.Sequence != nil {
		b.sequence, b.hasSequence = *doc.Sequence, true
	}
	if doc.RefreshHint != nil && *doc.RefreshHint > 0 {
		b.refreshHint = time.Duration(*doc.RefreshHint) * time.Second
	}
	for i, k := range *doc.Keys {
		if k.Use != "x509-svid" || k.Kty == "" || len(k.X5c) == 0 {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(k.X5c[0])
		if err != nil {
			return nil, fmt.Errorf("SPIFFE bundle: key %d: x5c: %w", i, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("SPIFFE bundle: key %d: %w", i, err)
		}
		b.roots = append(b.roots, c)
	}
	return b, nil
}

func (b *spiffeBundle) pool() *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range b.roots {
		p.AddCert(c)
	}
	return p
}

// bundleEndpoint is a client of omega's SPIFFE bundle endpoint
// (GET /v1/spiffe-bundle) with the https_spiffe profile (SPIFFE Federation
// §5.2.2): omega's server certificate must be an X.509-SVID for endpointID.
// The endpoint is self-serving, so each connection is checked against the
// latest bundle fetched from it (§5.2.2.4). The first one comes from the
// material volume: the stored SPIFFE bundle if a previous run wrote one,
// otherwise omega's CA certificate from the pki job.
type bundleEndpoint struct {
	url        string
	endpointID string
	dir        string
	client     *http.Client

	mu     sync.Mutex
	latest *spiffeBundle
}

func newBundleEndpoint(dir, omegaURL, endpointID string) (*bundleEndpoint, error) {
	e := &bundleEndpoint{url: omegaURL + "/v1/spiffe-bundle", endpointID: endpointID, dir: dir}
	if data, err := os.ReadFile(filepath.Join(dir, spiffeBundleFile)); err == nil { //nolint:gosec // material volume
		if e.latest, err = parseSPIFFEBundle(data); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		ca, err := loadCerts(filepath.Join(dir, "omega-ca.pem"))
		if err != nil {
			return nil, err
		}
		e.latest = &spiffeBundle{roots: ca}
	}
	e.client = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Under https_spiffe the server's identity is its SPIFFE ID,
			// not the host name, so Go's host name check is replaced by
			// verifyPeer.
			InsecureSkipVerify:    true, //nolint:gosec // verifyPeer does the verification
			VerifyPeerCertificate: e.verifyPeer,
		}},
		// A redirect keeps the same TLS check, so it must lead to a server
		// with the same SPIFFE ID (§5.2.2.4).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return fmt.Errorf("refusing redirect to %s", req.URL.Redacted())
			}
			return nil
		},
	}
	return e, nil
}

// verifyPeer checks that the server certificate is an X.509-SVID for
// e.endpointID (X.509-SVID §5) that chains to the latest bundle.
func (e *bundleEndpoint) verifyPeer(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("no server certificate")
	}
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		certs[i] = c
	}
	leaf := certs[0]
	switch {
	case len(leaf.URIs) != 1:
		return fmt.Errorf("server certificate has %d URI SANs; an X.509-SVID has exactly one", len(leaf.URIs))
	case leaf.URIs[0].String() != e.endpointID:
		return fmt.Errorf("server is %s, not %s", leaf.URIs[0], e.endpointID)
	case leaf.IsCA:
		return errors.New("server certificate is a CA")
	case leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0,
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0:
		return errors.New("server certificate's key usage is not a leaf X.509-SVID's")
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	e.mu.Lock()
	roots := e.latest.pool()
	e.mu.Unlock()
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// fetch gets the bundle once and installs it.
func (e *bundleEndpoint) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", e.url, resp.Status)
	}
	b, err := parseSPIFFEBundle(data)
	if err != nil {
		return err
	}
	return e.install(b)
}

// interval is the time to the next poll: the bundle's spiffe_refresh_hint,
// or five minutes without one (SPIFFE Federation §4.1).
func (e *bundleEndpoint) interval() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.latest.refreshHint > 0 {
		return e.latest.refreshHint
	}
	return defaultBundleRefresh
}

// watch polls the endpoint until ctx is done. A failed poll is retried at
// the next interval (SPIFFE Federation §6.2), and the stored bundle stays.
func (e *bundleEndpoint) watch(ctx context.Context) error {
	for {
		if err := e.fetch(ctx); err != nil {
			log.Printf("bundle not updated: %v; keeping the one in use", err)
		}
		t := time.NewTimer(e.interval())
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// install writes b over the stored bundle unless it is older. The sequence
// number orders bundles (SPIFFE Federation §4.2; SPIFFE Trust Domain and
// Bundle §4.1.1), so once the stored bundle has one, a bundle without one, or
// with one that is not higher, is refused.
func (e *bundleEndpoint) install(b *spiffeBundle) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if bytes.Equal(e.latest.raw, b.raw) {
		return nil
	}
	if e.latest.hasSequence {
		switch {
		case !b.hasSequence:
			return fmt.Errorf("the bundle has no spiffe_sequence; the stored one has %d", e.latest.sequence)
		case b.sequence <= e.latest.sequence:
			return fmt.Errorf("spiffe_sequence %d is not above the stored %d", b.sequence, e.latest.sequence)
		}
	}
	var roots []byte
	for _, c := range b.roots {
		roots = append(roots, certPEM(c)...)
	}
	if err := writeAtomic(e.dir, x509BundleFile, roots); err != nil {
		return err
	}
	if err := writeAtomic(e.dir, spiffeBundleFile, b.raw); err != nil {
		return err
	}
	e.latest = b
	log.Printf("wrote omega's bundle: spiffe_sequence %d, %d X.509 authorities", b.sequence, len(b.roots))
	return nil
}

// writeAtomic replaces dir/name through a temporary file and a rename, so a
// reader sees the old file or the new one, never a partial write.
func writeAtomic(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil { // read by containers that run as other users
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

func loadCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // material volume
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return certs, nil
}

// runBundles keeps omega's bundle in the material volume current.
func runBundles() error {
	e, err := newBundleEndpoint(env("OUT", "/material"), env("OMEGA_URL", "https://omega.omega.local"), omegaEndpointID)
	if err != nil {
		return err
	}
	log.Printf("watching %s (https_spiffe, endpoint %s)", e.url, e.endpointID)
	return e.watch(context.Background())
}
