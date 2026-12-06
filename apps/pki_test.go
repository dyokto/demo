package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	ca, key, err := loadOrCreateOmegaCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func TestOmegaCAIsKeptOnRerun(t *testing.T) {
	dir := t.TempDir()
	first, _, err := loadOrCreateOmegaCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := loadOrCreateOmegaCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.SerialNumber.Cmp(again.SerialNumber) != 0 {
		t.Fatal("a rerun made a new CA; omega would no longer trust the new leaves")
	}
}

func TestParseCARejectsBadPEM(t *testing.T) {
	if _, _, err := parseCA([]byte("not pem"), []byte("not pem")); err == nil {
		t.Fatal("parseCA accepted garbage")
	}
}

func TestIssuedLeafIsAClientSVIDOfThatCAOnly(t *testing.T) {
	ca, caKey := testCA(t)
	other, _ := testCA(t)
	id, _ := url.Parse("spiffe://omega.local/agents/planner")
	certPEM, keyPEM, err := issue(ca, caKey, leaf{uris: []*url.URL{id}})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if got := pair.Leaf.URIs; len(got) != 1 || got[0].String() != id.String() {
		t.Fatalf("URI SANs = %v", got)
	}
	verify := func(root *x509.Certificate) error {
		roots := x509.NewCertPool()
		roots.AddCert(root)
		_, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		return err
	}
	if err := verify(ca); err != nil {
		t.Fatalf("leaf does not verify as a client certificate: %v", err)
	}
	if err := verify(other); err == nil {
		t.Fatal("leaf verified against another CA")
	}
}

// fakeOmega answers POST /v1/svid like omega with --require-auth: the caller
// must present a certificate for the SPIFFE ID it asks for.
func fakeOmega(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			SPIFFEID string `json:"spiffe_id"`
			CSR      string `json:"csr"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		if len(peer.URIs) != 1 || peer.URIs[0].String() != in.SPIFFEID {
			http.Error(w, "caller may not request this identity", http.StatusForbidden)
			return
		}
		block, _ := pem.Decode([]byte(in.CSR))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		id, _ := url.Parse(in.SPIFFEID)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			URIs:         []*url.URL{id},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"svid": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		})
	}))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srvCert, srvKey, err := issue(ca, caKey, leaf{ips: []net.IP{net.IPv4(127, 0, 0, 1)}})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func svidFor(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, srv *httptest.Server, held, asks string) *svidSource {
	t.Helper()
	id, _ := url.Parse(held)
	certPEM, keyPEM, err := issue(ca, caKey, leaf{uris: []*url.URL{id}})
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &svidSource{omega: srv.URL, id: asks, roots: roots, cert: pair}
}

func TestRenewGetsANewKeyForTheSameID(t *testing.T) {
	ca, caKey := testCA(t)
	srv := fakeOmega(t, ca, caKey)
	const id = "spiffe://omega.local/agents/coder"
	s := svidFor(t, ca, caKey, srv, id, id)
	before := s.cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	if err := s.renew(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := s.cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	if before.Equal(after) {
		t.Fatal("renewal kept the old key")
	}
	if got := s.cert.Leaf.URIs[0].String(); got != id {
		t.Fatalf("renewed SVID is for %s", got)
	}
}

func TestRenewForAnotherIDIsRefusedAndKeepsTheSVID(t *testing.T) {
	ca, caKey := testCA(t)
	srv := fakeOmega(t, ca, caKey)
	s := svidFor(t, ca, caKey, srv, "spiffe://omega.local/agents/planner", "spiffe://omega.local/agents/coder")
	held := s.cert.Leaf.SerialNumber
	if err := s.renew(t.Context()); err == nil {
		t.Fatal("renewal for another SPIFFE ID succeeded")
	}
	if s.cert.Leaf.SerialNumber.Cmp(held) != 0 {
		t.Fatal("a refused renewal replaced the SVID")
	}
}
