package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
)

// runRotationCheck is the coder's side of scripts/rotate.sh, run after omega
// has activated a new CA. It renews the coder's X.509-SVID at omega, checks
// that the new one does not chain to the CA the pki job wrote (the one
// laissez had when it started), and calls GitHub through laissez with it.
// laissez accepts that SVID only if it has picked up the bundle with the new
// CA.
func runRotationCheck() error {
	material := env("MATERIAL", "/material")
	ctx := context.Background()
	svid, err := newSVIDSource(ctx, env("OMEGA_URL", "https://omega.omega.local"),
		env("CODER_ID", "spiffe://omega.local/agents/coder"),
		material+"/coder.pem", material+"/coder-key.pem", material+"/omega-ca.pem")
	if err != nil {
		return err
	}
	cert, err := svid.current(ctx)
	if err != nil {
		return err
	}
	startup, err := loadRoots([]string{material + "/omega-ca.pem"})
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{Roots: startup, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	if _, err := cert.Leaf.Verify(opts); err == nil {
		return fmt.Errorf("the coder's new SVID (issuer %q) still chains to the CA laissez started with",
			cert.Leaf.Issuer.CommonName)
	}
	log.Printf("the coder's new SVID is signed by %q, not by the CA laissez started with", cert.Leaf.Issuer.CommonName)

	roots, err := loadRoots(strings.Split(env("EGRESS_ROOTS", "/material/demo-ca.pem,/laissez-ca/laissez-ca.pem"), ","))
	if err != nil {
		return err
	}
	proxy, err := url.Parse(env("LAISSEZ_URL", "https://laissez:8443"))
	if err != nil {
		return err
	}
	target := "https://api.github.com/repos/dyokto/laissez"
	resp, err := egressClient(proxy, cert, roots).Get(target)
	if err != nil {
		return fmt.Errorf("through laissez with the new SVID: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	// The fake GitHub echoes the token it got; the real one answers with the
	// repository, and only to a token it issued (compose.github.yaml).
	var gh struct {
		Authorization string `json:"authorization_seen_by_gh"`
		FullName      string `json:"full_name"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &gh) != nil ||
		(gh.Authorization == "" && gh.FullName != "dyokto/laissez") {
		return fmt.Errorf("GET %s through laissez: status %d: %.300s", target, resp.StatusCode, body)
	}
	if gh.FullName != "" {
		log.Printf("laissez accepted it: GET %s -> %d, GitHub answered for %s", target, resp.StatusCode, gh.FullName)
	} else {
		log.Printf("laissez accepted it: GET %s -> %d, GitHub saw %q", target, resp.StatusCode, gh.Authorization)
	}
	return nil
}
