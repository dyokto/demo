package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// The coder gets its X.509-SVID from an omega agent over the SPIFFE
// Workload API, through the omega CLI that is copied into the image.

// fetchX509SVID asks the omega agent on socket for an X.509-SVID and returns
// it as a TLS client certificate.
func fetchX509SVID(ctx context.Context, socket string) (tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "svid-")
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if out, err := exec.CommandContext(ctx, "omega", "svid", "fetch",
		"--socket", socket, "--out-dir", dir).CombinedOutput(); err != nil {
		return tls.Certificate{}, fmt.Errorf("omega svid fetch: %w: %s", err, out)
	}
	return tls.LoadX509KeyPair(filepath.Join(dir, "svid.pem"), filepath.Join(dir, "key.pem"))
}
