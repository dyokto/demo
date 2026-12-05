package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The agents get their identities from an omega agent over the SPIFFE
// Workload API, through the omega CLI that is copied into the image. Nothing
// here talks to the omega control plane directly.

// fetchJWTSVID asks the omega agent on socket for a JWT-SVID for audience and
// returns the SPIFFE ID and the token.
func fetchJWTSVID(ctx context.Context, socket, audience string) (id, token string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "omega", "svid", "jwt-fetch",
		"--socket", socket, "--audience", audience).Output()
	if err != nil {
		return "", "", fmt.Errorf("omega svid jwt-fetch: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "# spiffe-id:"):
			id = strings.TrimSpace(strings.TrimPrefix(line, "# spiffe-id:"))
		case line != "" && !strings.HasPrefix(line, "#"):
			token = line
		}
	}
	if id == "" || token == "" {
		return "", "", fmt.Errorf("omega svid jwt-fetch: no token in output")
	}
	return id, token, nil
}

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
