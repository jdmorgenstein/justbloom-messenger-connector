// Command signinbrowser is the remote sign-in browser of T368: one container
// per Messenger sign-in, started by the hosting Worker's MessengerSignInBrowser
// Durable Object, destroyed by it after the handoff, a close, 15 idle minutes
// or 40 minutes open. See browser.go for what it does and does not do.
//
// Every route needs Authorization: Bearer $BROWSER_ADMIN_TOKEN (at least 40
// characters, from the Durable Object; the browser itself never sees it).
//
// AGPL-3.0, as the rest of this folder (NOTICE).
package main

import (
	"crypto/subtle"
	"log"
	"net/http"
	"os"
	"time"
)

func authed(r *http.Request, key string) bool {
	got := r.Header.Get("Authorization")
	return len(key) >= 40 && subtle.ConstantTimeCompare([]byte(got), []byte("Bearer "+key)) == 1
}

func mux(key string) *http.ServeMux {
	m := http.NewServeMux()
	api := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !authed(r, key) || r.URL.RawQuery != "" && r.URL.Path != "/browser/frame" {
				http.NotFound(w, r)
				return
			}
			h(w, r)
		}
	}
	m.HandleFunc("/health", api(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	browserRoutes(m, api)
	return m
}

func main() {
	log.SetFlags(0)
	key := os.Getenv("BROWSER_ADMIN_TOKEN")
	if len(key) < 40 {
		log.Fatal(`{"event":"browser_not_configured"}`)
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{Addr: ":" + port, Handler: mux(key), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
