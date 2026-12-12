package service

import (
	"context"
	"net/http"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Review round 1, M1 (T120 R2 [O7], edge cases 6.3): "Sign in again" is placed
// in its old session's container, and the two count as one place there until
// the old session's DELETE. A cold start restores every session the hosting
// Worker lists, a renewal and its old session included.
func TestRenewalTakesItsOldSessionsPlace(t *testing.T) {
	w := newWorld(t)
	id := func(n byte) string { return "aaaaaaaa-aaaa-4aaa-8aaa-00000000000" + string('0'+n) }
	put := func(n byte, replaces string) (int, map[string]any) {
		body := map[string]string{"deliveryToken": token}
		if replaces != "" {
			body["replaces"] = replaces
		}
		return w.call(t, http.MethodPut, "/sessions/"+id(n), body)
	}
	for n := byte(1); n <= 3; n++ {
		if code, ans := put(n, ""); code != 200 {
			t.Fatalf("place %d: %d %v", n, code, ans)
		}
	}
	for _, c := range []struct {
		n        byte
		replaces string
		why      string
	}{{5, "", "a new account"}, {5, id(9), "a session this container does not hold"}, {5, id(5), "itself"}} {
		if code, ans := put(c.n, c.replaces); code != 503 && code != 400 || code == 503 && ans["error"] != "pool_full" {
			t.Fatalf("%s found a place: %d %v", c.why, code, ans)
		}
	}
	if code, ans := put(4, id(2)); code != 200 {
		t.Fatalf("the renewal of a session in a full container: %d %v", code, ans)
	}
	if w.svc.Admitted() != 4 {
		t.Fatalf("admitted %d", w.svc.Admitted())
	}
	if code, ans := put(6, id(2)); code != 503 || ans["error"] != "pool_full" {
		t.Fatalf("a second renewal of the same session found a place: %d %v", code, ans)
	}
	// The old session's DELETE: the renewal holds that place alone, and the container is still full.
	if code, _ := w.call(t, http.MethodDelete, "/sessions/"+id(2), nil); code != 200 {
		t.Fatal("delete")
	}
	if code, ans := put(6, ""); code != 503 || ans["error"] != "pool_full" {
		t.Fatalf("after the old DELETE a new account found a place: %d %v", code, ans)
	}

	// A cold start while a renewal and its old session are both reserved: all four come back.
	w2 := newWorld(t)
	w2.signIn(t) // the shared vault now holds an account, so each restored session stays
	svc := New(Config{AdminToken: admin, CRMOrigin: "http://127.0.0.1:1", Log: w2.svc.cfg.Log,
		Open: func(context.Context, string) (Vault, error) { return w2.vault, nil },
		New: func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) {
			return w2.fake, nil
		},
	})
	t.Cleanup(svc.Shutdown)
	svc.Restore(context.Background(), []string{id(1), id(2), id(3), id(4)})
	if svc.Admitted() != 4 {
		t.Fatalf("a cold start restored %d of the 4 reserved sessions", svc.Admitted())
	}
}

// Review round 1, M1: the hosting Worker is ready when /health's admitted equals
// its own list (messenger-hosting/worker.ts run()). As in the Telegram
// connector, health answers with the list the hosting Worker gives through
// state.internal, not with the sessions in memory: those lag a PUT that is
// being forwarded, a restore's staggered start and a dropped unfinished sign-in.
func TestHealthAnswersTheHostingWorkersList(t *testing.T) {
	w := newWorld(t)
	listed := []string{session, "aaaaaaaa-aaaa-4aaa-8aaa-000000000002"}
	var fail error
	w.svc.cfg.Admission = func(context.Context) ([]string, error) { return listed, fail }
	if code, ans := w.call(t, http.MethodGet, "/health", nil); code != 200 || ans["ok"] != true || ans["admitted"] != float64(2) {
		t.Fatalf("health: %d %v", code, ans)
	}
	fail = context.DeadlineExceeded
	if code, _ := w.call(t, http.MethodGet, "/health", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("health without the list: %d", code)
	}
}
