package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBundleEndpoint serves a SPIFFE bundle with a server certificate that
// the test can swap, like omega's GET /v1/spiffe-bundle. It asks for no
// client certificate (SPIFFE Federation §5.2.2.3).
type fakeBundleEndpoint struct {
	*httptest.Server
	mu   sync.Mutex
	cert tls.Certificate
	doc  []byte
}

func newFakeBundleEndpoint(t *testing.T) *fakeBundleEndpoint {
	t.Helper()
	f := &fakeBundleEndpoint{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/spiffe-bundle" {
			http.NotFound(w, r)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(f.doc)
	}))
	// httptest fills in its own certificate, which crypto/tls would pick
	// over GetCertificate for a client that sends no SNI.
	f.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{f.cert}}, nil
		},
	}
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

// bundleDoc is a SPIFFE bundle with the X.509 authorities cas, a JWT key
// that the client must leave alone, and sequence seq (none if seq is 0).
func bundleDoc(t *testing.T, seq uint64, cas ...*x509.Certificate) []byte {
	t.Helper()
	keys := []map[string]any{{"kty": "EC", "use": "jwt-svid", "kid": "k1", "crv": "P-256", "x": "x", "y": "y"}}
	for _, c := range cas {
		keys = append(keys, map[string]any{"kty": "EC", "use": "x509-svid", "x5c": []string{base64.StdEncoding.EncodeToString(c.Raw)}})
	}
	doc := map[string]any{"spiffe_refresh_hint": 10, "keys": keys}
	if seq > 0 {
		doc["spiffe_sequence"] = seq
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// leafDER issues a certificate from ca for uris and returns its DER.
func leafDER(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, uris ...string) []byte {
	t.Helper()
	l := leaf{ips: []net.IP{net.IPv4(127, 0, 0, 1)}}
	for _, id := range uris {
		u, _ := url.Parse(id)
		l.uris = append(l.uris, u)
	}
	certPEM, _, err := issue(ca, caKey, l)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	return block.Bytes
}

// serve makes the endpoint present a certificate from ca for id (no URI SAN
// if id is "") and serve doc.
func (f *fakeBundleEndpoint) serve(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, id string, doc []byte) {
	t.Helper()
	l := leaf{ips: []net.IP{net.IPv4(127, 0, 0, 1)}}
	if id != "" {
		u, _ := url.Parse(id)
		l.uris = []*url.URL{u}
	}
	certPEM, keyPEM, err := issue(ca, caKey, l)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cert, f.doc = pair, doc
}

// material is a material volume with omega's CA from the pki job in it.
func material(t *testing.T, ca *x509.Certificate) string {
	t.Helper()
	dir := t.TempDir()
	if err := write(dir, "omega-ca.pem", certPEM(ca)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func bundleClient(t *testing.T, dir string, f *fakeBundleEndpoint) *bundleEndpoint {
	t.Helper()
	e, err := newBundleEndpoint(dir, f.URL, omegaEndpointID)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// written returns the stored SPIFFE bundle, checking that the PEM file
// holds the same X.509 authorities.
func written(t *testing.T, dir string) *spiffeBundle {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, spiffeBundleFile))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseSPIFFEBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := os.ReadFile(filepath.Join(dir, x509BundleFile))
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	for _, c := range b.roots {
		want = append(want, certPEM(c)...)
	}
	if !bytes.Equal(pemBytes, want) {
		t.Fatalf("%s does not hold the authorities in %s", x509BundleFile, spiffeBundleFile)
	}
	return b
}

func TestBundleEndpointFollowsACARotation(t *testing.T) {
	ca1, key1 := testCA(t)
	ca2, key2 := testCA(t)
	f := newFakeBundleEndpoint(t)
	dir := material(t, ca1)
	e := bundleClient(t, dir, f)
	ctx := context.Background()

	f.serve(t, ca1, key1, omegaEndpointID, bundleDoc(t, 1, ca1))
	if err := e.fetch(ctx); err != nil {
		t.Fatalf("first fetch, checked against omega's CA from the pki job: %v", err)
	}
	if b := written(t, dir); b.sequence != 1 || len(b.roots) != 1 {
		t.Fatalf("after the first fetch: sequence %d, %d authorities", b.sequence, len(b.roots))
	}
	if got, _ := os.ReadFile(filepath.Join(dir, spiffeBundleFile)); !bytes.Equal(got, bundleDoc(t, 1, ca1)) {
		t.Fatal("the stored bundle is not the one omega served")
	}

	// omega prepares the next CA and still serves with the old one.
	f.serve(t, ca1, key1, omegaEndpointID, bundleDoc(t, 2, ca1, ca2))
	if err := e.fetch(ctx); err != nil {
		t.Fatal(err)
	}
	if b := written(t, dir); b.sequence != 2 || len(b.roots) != 2 {
		t.Fatalf("after prepare: sequence %d, %d authorities", b.sequence, len(b.roots))
	}

	// omega serves with the new CA and drops the old one. Only the bundle
	// fetched last vouches for the new server certificate.
	f.serve(t, ca2, key2, omegaEndpointID, bundleDoc(t, 3, ca2))
	if err := e.fetch(ctx); err != nil {
		t.Fatalf("fetch from a server certificate of the new CA: %v", err)
	}
	if b := written(t, dir); b.sequence != 3 || len(b.roots) != 1 || !b.roots[0].Equal(ca2) {
		t.Fatalf("after retire: sequence %d, %d authorities", b.sequence, len(b.roots))
	}

	// A restarted client starts from the stored bundle, not the pki CA.
	if err := bundleClient(t, dir, f).fetch(ctx); err != nil {
		t.Fatalf("restarted client: %v", err)
	}
}

func TestBundleEndpointMustBeTheConfiguredSVID(t *testing.T) {
	ca, key := testCA(t)
	other, otherKey := testCA(t)
	for name, serve := range map[string]func(*fakeBundleEndpoint){
		"another SPIFFE ID": func(f *fakeBundleEndpoint) {
			f.serve(t, ca, key, "spiffe://omega.local/agents/coder", bundleDoc(t, 1, ca))
		},
		"no SPIFFE ID (a web PKI certificate)": func(f *fakeBundleEndpoint) {
			f.serve(t, ca, key, "", bundleDoc(t, 1, ca))
		},
		"a CA the client does not have": func(f *fakeBundleEndpoint) {
			f.serve(t, other, otherKey, omegaEndpointID, bundleDoc(t, 1, other))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeBundleEndpoint(t)
			serve(f)
			dir := material(t, ca)
			if err := bundleClient(t, dir, f).fetch(context.Background()); err == nil {
				t.Fatal("fetched a bundle from a server that is not omega's endpoint")
			}
			if _, err := os.Stat(filepath.Join(dir, spiffeBundleFile)); err == nil {
				t.Fatal("wrote a bundle anyway")
			}
		})
	}
}

// signedBy issues a certificate from ca for omegaEndpointID with tmpl's
// basic constraints and key usage.
func signedBy(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl x509.Certificate) []byte {
	t.Helper()
	id, _ := url.Parse(omegaEndpointID)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.URIs = []*url.URL{id}
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyPeerAcceptsOnlyALeafSVID(t *testing.T) {
	ca, key := testCA(t)
	other, otherKey := testCA(t)
	e := &bundleEndpoint{endpointID: omegaEndpointID, latest: &spiffeBundle{roots: []*x509.Certificate{ca}}}
	for name, tc := range map[string]struct {
		raw  [][]byte
		want bool
	}{
		"omega's X.509-SVID":          {[][]byte{leafDER(t, ca, key, omegaEndpointID)}, true},
		"two URI SANs":                {[][]byte{leafDER(t, ca, key, omegaEndpointID, "spiffe://omega.local/other")}, false},
		"from a CA not in the bundle": {[][]byte{leafDER(t, other, otherKey, omegaEndpointID)}, false},
		"a CA with omega's ID": {[][]byte{signedBy(t, ca, key, x509.Certificate{
			BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature})}, false},
		"a leaf that may sign certificates": {[][]byte{signedBy(t, ca, key, x509.Certificate{
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign})}, false},
		"a leaf without digitalSignature": {[][]byte{signedBy(t, ca, key, x509.Certificate{
			KeyUsage: x509.KeyUsageKeyAgreement})}, false},
		"the CA itself":     {[][]byte{ca.Raw}, false},
		"no certificate":    {nil, false},
		"not a certificate": {[][]byte{[]byte("junk")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := e.verifyPeer(tc.raw, nil); (err == nil) != tc.want {
				t.Fatalf("verifyPeer: %v", err)
			}
		})
	}
}

func TestOlderBundleIsNotWritten(t *testing.T) {
	ca1, key1 := testCA(t)
	ca2, _ := testCA(t)
	for name, seq := range map[string]uint64{
		"lower spiffe_sequence": 4,
		"no spiffe_sequence":    0,
		"same spiffe_sequence":  5,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeBundleEndpoint(t)
			dir := material(t, ca1)
			e := bundleClient(t, dir, f)
			f.serve(t, ca1, key1, omegaEndpointID, bundleDoc(t, 5, ca1))
			if err := e.fetch(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.serve(t, ca1, key1, omegaEndpointID, bundleDoc(t, seq, ca1, ca2))
			err := e.fetch(context.Background())
			if err == nil || !strings.Contains(err.Error(), "spiffe_sequence") {
				t.Fatalf("err = %v, want a refusal over spiffe_sequence", err)
			}
			if b := written(t, dir); b.sequence != 5 || len(b.roots) != 1 {
				t.Fatalf("stored bundle changed: sequence %d, %d authorities", b.sequence, len(b.roots))
			}
		})
	}
}

func TestParseSPIFFEBundle(t *testing.T) {
	ca, _ := testCA(t)
	x5c := base64.StdEncoding.EncodeToString(ca.Raw)
	type want struct {
		roots  int
		hint   time.Duration
		seq    uint64
		hasSeq bool
	}
	for name, tc := range map[string]struct {
		doc  string
		ok   bool
		want want
	}{
		"omega's shape": {
			`{"spiffe_sequence":7,"spiffe_refresh_hint":10,"keys":[{"kty":"EC","use":"x509-svid","x5c":["` + x5c + `"]},{"kty":"EC","use":"jwt-svid","kid":"a"}]}`,
			true, want{1, 10 * time.Second, 7, true},
		},
		"unknown use and no use are skipped": {
			`{"keys":[{"kty":"EC","use":"wit-svid","x5c":["` + x5c + `"]},{"kty":"EC","x5c":["` + x5c + `"]}]}`,
			true, want{},
		},
		"no x5c is skipped":             {`{"keys":[{"kty":"EC","use":"x509-svid"}]}`, true, want{}},
		"empty keys (revoked)":          {`{"spiffe_sequence":2,"keys":[]}`, true, want{0, 0, 2, true}},
		"no keys member":                {`{"spiffe_sequence":2}`, false, want{}},
		"negative sequence":             {`{"spiffe_sequence":-1,"keys":[]}`, false, want{}},
		"fractional sequence":           {`{"spiffe_sequence":1.5,"keys":[]}`, false, want{}},
		"string sequence":               {`{"spiffe_sequence":"1","keys":[]}`, false, want{}},
		"x5c that is not base64":        {`{"keys":[{"kty":"EC","use":"x509-svid","x5c":["%%%"]}]}`, false, want{}},
		"x5c that is not a certificate": {`{"keys":[{"kty":"EC","use":"x509-svid","x5c":["AAAA"]}]}`, false, want{}},
		"not JSON":                      {`keys`, false, want{}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := parseSPIFFEBundle([]byte(tc.doc))
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
			if err != nil {
				return
			}
			got := want{len(b.roots), b.refreshHint, b.sequence, b.hasSequence}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestIntervalFollowsTheHint(t *testing.T) {
	e := &bundleEndpoint{latest: &spiffeBundle{refreshHint: 10 * time.Second}}
	if got := e.interval(); got != 10*time.Second {
		t.Fatalf("hint 10s: next poll in %s", got)
	}
	e.latest = &spiffeBundle{}
	if got := e.interval(); got != defaultBundleRefresh {
		t.Fatalf("no hint: next poll in %s", got)
	}
}

func TestWriteAtomicLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	for _, data := range []string{"one", "two"} {
		if err := writeAtomic(dir, "f", []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "f" {
		t.Fatalf("directory holds %v", entries)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "f")); string(got) != "two" {
		t.Fatalf("f = %q", got)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "f")); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestOmegaServerCertificateIsTheEndpointSVID(t *testing.T) {
	out := t.TempDir()
	t.Setenv("OUT", out)
	t.Setenv("OMEGA_DATA", t.TempDir())
	if err := runPKI(); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(out, "omega.pem"), filepath.Join(out, "omega-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadCerts(filepath.Join(out, "omega-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	e := &bundleEndpoint{endpointID: omegaEndpointID, latest: &spiffeBundle{roots: ca}}
	if err := e.verifyPeer(pair.Certificate, nil); err != nil {
		t.Fatalf("omega's server certificate is not the endpoint's X.509-SVID: %v", err)
	}
	if err := pair.Leaf.VerifyHostname("omega.omega.local"); err != nil {
		t.Fatal(err)
	}
}
