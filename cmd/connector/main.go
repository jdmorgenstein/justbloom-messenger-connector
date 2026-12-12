// Command connector is the Messenger connector's HTTP service, run by the
// private hosting Worker in a Cloudflare container (T120 edge cases 7 and 10).
// It talks to Just Bloom only over HTTP: the hosting Worker calls its routes,
// and it calls http://state.internal (the vaults) and http://crm.internal (the
// backend). Environment: CONNECTOR_ADMIN_TOKEN, STATE_ORIGIN, CRM_ORIGIN, PORT.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/meta"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/vault"
)

func main() {
	log := logx.New(os.Stdout)
	admin, stateOrigin, crmOrigin := os.Getenv("CONNECTOR_ADMIN_TOKEN"), os.Getenv("STATE_ORIGIN"), os.Getenv("CRM_ORIGIN")
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	// The admin token is read once and leaves the environment.
	_ = os.Unsetenv("CONNECTOR_ADMIN_TOKEN")
	if admin == "" || stateOrigin == "" || crmOrigin == "" {
		log.Event("error")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	svc := service.New(service.Config{
		AdminToken: admin,
		CRMOrigin:  crmOrigin,
		HTTP:       client,
		Log:        log,
		Open: func(ctx context.Context, session string) (service.Vault, error) {
			return vault.Open(ctx, client, stateOrigin, admin, session)
		},
		New: func(ctx context.Context, session string, rows map[string][]byte, v service.Vault) (provider.Provider, error) {
			return meta.New(ctx, rows, v, log)
		},
		Admission: func(ctx context.Context) ([]string, error) {
			return admittedSessions(ctx, client, stateOrigin, admin)
		},
		RestoreJitter:    60 * time.Second,
		MinFullReconnect: time.Hour,
	})
	srv := &http.Server{Addr: ":" + port, Handler: svc, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		ids, err := admittedSessions(ctx, client, stateOrigin, admin)
		if err != nil {
			log.Event("restore_failed")
			return
		}
		svc.Restore(ctx, ids)
	}()
	go func() {
		<-ctx.Done()
		svc.Shutdown()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Event("started")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Event("error")
		os.Exit(1)
	}
}

func admittedSessions(ctx context.Context, client *http.Client, origin, admin string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/sessions", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Sessions []string `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Sessions, nil
}
