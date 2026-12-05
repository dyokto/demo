package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

// runPlanner is the agent a person talks to. It sits behind Envoy's edge
// listener, where portero has already checked the person's JWT-SVID with
// omega's PDP and passed the verified SPIFFE ID in X-Portero-Subject.
//
// For each request it fetches its own JWT-SVID from the omega agent and asks
// the coder for the same path through Envoy's mesh listener, where visado
// checks the planner (not the person) with omega's PDP.
func runPlanner() error {
	socket := env("SOCKET", "/run/omega/agent.sock")
	coderURL := env("CODER_URL", "http://coder.omega.local")
	audience := env("CODER_AUDIENCE", "http://coder.omega.local")
	client := &http.Client{Timeout: 15 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		id, token, err := fetchJWTSVID(r.Context(), socket, audience)
		if err != nil {
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, coderURL+r.URL.Path, nil)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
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
