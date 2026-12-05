package main

import (
	"encoding/json"
	"log"
	"net/http"
	"path"
	"time"
)

// runFakeGitHub serves api.github.com and github.com over TLS with the demo
// CA's certificate. laissez reaches it through its [upstream] resolve table.
//
// It answers the GitHub App installation token request
// (POST /app/installations/{id}/access_tokens) with a fixed token, and echoes
// the Authorization header of every other request, so the demo can show
// which credential actually reached GitHub.
func runFakeGitHub() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && path.Base(r.URL.Path) == "access_tokens" {
			var body map[string]any
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
			log.Printf("installation token requested: %s %v", r.URL.Path, body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":       "ghs_minted_by_laissez_for_coder",
				"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"permissions": body["permissions"],
			})
			return
		}
		log.Printf("%s %s%s authorization=%q", r.Method, r.Host, r.URL.RequestURI(), r.Header.Get("Authorization"))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host":                     r.Host,
			"path":                     r.URL.RequestURI(),
			"authorization_seen_by_gh": r.Header.Get("Authorization"),
		})
	})
	srv := &http.Server{
		Addr:              env("LISTEN", ":443"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("fake GitHub on %s", srv.Addr)
	return srv.ListenAndServeTLS(env("CERT", "/material/fakegithub.pem"), env("KEY", "/material/fakegithub-key.pem"))
}
