package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// runPlanner is the agent a person talks to. It sits behind Envoy's edge
// listener, where portero has already checked the person's JWT-SVID with
// omega's PDP and passed the verified SPIFFE ID in X-Portero-Subject.
//
// For each request it exchanges the person's token at omega for a delegated
// token (RFC 8693): sub is the person, act.sub and client_id the planner,
// bound to the planner's DPoP key. It sends that to the coder through
// Envoy's mesh listener, where visado checks that the planner holds the key
// and is the actor, and asks omega's PDP about the planner acting for the
// person.
func runPlanner() error {
	plannerID := env("PLANNER_ID", "spiffe://omega.local/agents/planner")
	coderURL := env("CODER_URL", "http://coder.omega.local")
	audience := env("CODER_AUDIENCE", "http://coder.omega.local")
	omegaURL := env("OMEGA_URL", "https://omega.omega.local")
	// The DPoP htu omega checks is its issuer URL, not the address it is
	// reached on here.
	omegaIssuer := env("OMEGA_ISSUER", "https://omega.omega.local")
	material := env("MATERIAL", "/material")
	svid, err := newSVIDSource(context.Background(), omegaURL, plannerID,
		material+"/planner.pem", material+"/planner-key.pem", material+"/omega-ca.pem")
	if err != nil {
		return err
	}
	// omega is reached over mTLS with the planner's X.509-SVID; the coder,
	// through Envoy's mesh listener, over plain HTTP.
	omega := svid.client()
	client := &http.Client{Timeout: 15 * time.Second}
	key, err := newDPoPKey()
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		person, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]any{"error": "no bearer token from portero"})
			return
		}
		// The actor token: a JWT-SVID for the planner, for omega. omega takes
		// it at the exchange only from the caller it names (--require-auth),
		// so it is useless without the planner's X.509-SVID.
		id, actor, err := mintJWTSVID(r.Context(), omega, omegaURL, plannerID, "omega-internal")
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		delegated, err := exchange(r.Context(), omega, key, omegaURL, omegaIssuer, person, actor, id, audience)
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]any{"error": "token exchange: " + err.Error()})
			return
		}
		target := coderURL + r.URL.Path
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		proof, err := key.proof(http.MethodGet, target, delegated)
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		req.Header.Set("Authorization", "DPoP "+delegated)
		req.Header.Set("DPoP", proof)
		resp, err := client.Do(req)
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

		out := map[string]any{
			"planner": map[string]any{
				"spiffe_id": id,
				"asked_by":  r.Header.Get("X-Portero-Subject"),
			},
			"coder_status": resp.StatusCode,
		}
		// The coder marks its own answers. An answer without the mark came
		// from the mesh gate in front of it, which is visado.
		if resp.Header.Get("X-Demo-Hop") != "coder" {
			out["denied_by"] = "visado"
		}
		var parsed any
		if json.Unmarshal(body, &parsed) == nil {
			out["coder"] = parsed
		} else {
			out["coder"] = string(body)
		}
		reply(w, resp.StatusCode, out)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	return serve(env("LISTEN", ":8080"), mux)
}

// mintJWTSVID asks omega's POST /v1/svid/jwt for a JWT-SVID. Under
// --require-auth omega issues one only for the caller's own SPIFFE ID.
func mintJWTSVID(ctx context.Context, client *http.Client, omegaURL, id, audience string) (string, string, error) {
	body, err := json.Marshal(map[string]any{"spiffe_id": id, "audience": []string{audience}, "ttl_seconds": 60})
	if err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, omegaURL+"/v1/svid/jwt", bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Token string `json:"token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out) != nil || out.Token == "" {
		return "", "", fmt.Errorf("POST /v1/svid/jwt: status %d", resp.StatusCode)
	}
	return id, out.Token, nil
}

// exchange trades the person's token for a delegated token at omega's
// POST /v1/token/exchange, bound to key with a DPoP proof (RFC 9449 §5).
func exchange(ctx context.Context, client *http.Client, key *dpopKey, omegaURL, omegaIssuer, subject, actor, actorID, audience string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"grant_type":          "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token":       subject,
		"subject_token_type":  "urn:ietf:params:oauth:token-type:jwt",
		"actor_token":         actor,
		"actor_token_type":    "urn:ietf:params:oauth:token-type:jwt",
		"requested_spiffe_id": actorID,
		"audience":            []string{audience},
		"scope":               "tools.read",
		"ttl_seconds":         60,
	})
	if err != nil {
		return "", err
	}
	proof, err := key.proof(http.MethodPost, omegaIssuer+"/v1/token/exchange", "")
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, omegaURL+"/v1/token/exchange", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil || out.TokenType != "DPoP" {
		return "", fmt.Errorf("status %d: %s", resp.StatusCode, raw)
	}
	return out.AccessToken, nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func serve(addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("listening on %s", addr)
	return srv.ListenAndServe()
}
