package service

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/signin"
)

var webCookies = map[string]any{"cookies": map[string]string{"c_user": "100000000000001", "xs": "secret-xs", "datr": "d", "sb": "s", "fr": "f"}}

func (w *world) web(t *testing.T) {
	t.Helper()
	if _, ans := w.call(t, http.MethodPut, "/sessions/"+session, map[string]any{"deliveryToken": token, "web": true}); ans["state"] != "waiting_browser" {
		t.Fatalf("a web sign-in starts waiting for the browser: %v", ans)
	}
}

// T368: a web sign-in asks Messenger Lite nothing, refuses password steps, and the handoff ends it as a password sign-in would.
func TestAWebSignInEndsLikeAPasswordSignIn(t *testing.T) {
	w := newWorld(t)
	w.web(t)
	if w.fake.CallCount("Login") != 0 {
		t.Fatal("a web sign-in asked Messenger Lite for a step")
	}
	if code, _ := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "a@example.test", "password": "p"}); code != http.StatusConflict {
		t.Fatalf("a password step while waiting for the browser: %d", code)
	}
	w.fake.ScriptLogin(fake.Done("100000000000001", "Ana"))
	code, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/web-session", webCookies)
	if code != http.StatusOK || ans["state"] != "ready" {
		t.Fatalf("%d %v", code, ans)
	}
	waitFor(t, "ready delivered", func() bool { _, ok := w.crm.find(kind("state")); return ok })
	dump := w.vault.dump()
	for _, row := range []string{"s:account", "s:token"} {
		if !strings.Contains(dump, row) {
			t.Fatalf("no %s row after the handoff", row)
		}
	}
	for _, c := range w.fake.Calls() {
		if c.Method == "StartWeb" && c.Detail != "c_user,datr,fr,sb,xs" {
			t.Fatalf("StartWeb got %q", c.Detail)
		}
	}
	if strings.Contains(w.logs.String(), "secret-xs") {
		t.Fatal("a cookie value reached the log")
	}
	// A second handoff to a connected session changes nothing.
	if code, _ := w.call(t, http.MethodPost, "/sessions/"+session+"/web-session", webCookies); code != http.StatusConflict {
		t.Fatalf("a handoff after ready: %d", code)
	}
}

// T368: the handoff is only for a web sign-in, with a cookies object and nothing else.
func TestTheHandoffIsRefusedOutsideAWebSignInOrMalformed(t *testing.T) {
	w := newWorld(t)
	w.fake.ScriptLogin(fake.PasswordStep())
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	if code, _ := w.call(t, http.MethodPost, "/sessions/"+session+"/web-session", webCookies); code != http.StatusConflict {
		t.Fatalf("a handoff to a password sign-in: %d", code)
	}
	w2 := newWorld(t)
	w2.web(t)
	for _, body := range []any{map[string]any{}, map[string]any{"cookies": map[string]string{}}, map[string]any{"cookies": map[string]string{"xs": "x"}, "extra": 1}, map[string]any{"cookies": map[string]string{"xs": strings.Repeat("x", 5000)}}} {
		if code, _ := w2.call(t, http.MethodPost, "/sessions/"+session+"/web-session", body); code != http.StatusBadRequest {
			t.Fatalf("%v: %d", body, code)
		}
	}
	if w2.fake.CallCount("StartWeb") != 0 {
		t.Fatal("a malformed handoff reached the provider")
	}
}

// T368: a session Facebook refuses, or one that cannot be reached, closes the sign-in; it never waits for a browser that is gone.
func TestARefusedOrUnreachableHandoffClosesTheSignIn(t *testing.T) {
	for reply, want := range map[*fake.LoginReply]signin.Code{
		ptr(fake.Fails(provider.ErrCodeCheckpoint)):  signin.CodeCheckNeeded,
		ptr(fake.FailsWith(provider.ErrUnreachable)): signin.CodeUnreachable,
	} {
		w := newWorld(t)
		w.web(t)
		w.fake.ScriptLogin(*reply)
		_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/web-session", webCookies)
		if ans["state"] != "closed" || ans["error"] != string(want) {
			t.Fatalf("want closed %s, got %v", want, ans)
		}
		if strings.Contains(w.vault.dump(), "s:account") {
			t.Fatal("a refused handoff committed an account")
		}
	}
}

// T368: a web sign-in waits up to BrowserTTL, not the password sign-in's 10 minutes.
func TestAWebSignInWaitsForTheBrowsersLimit(t *testing.T) {
	w := newWorld(t)
	var mu sync.Mutex
	now := time.Now()
	w.svc.cfg.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	w.web(t)
	advance(signin.PendingTTL + time.Minute)
	if ans := w.get(t); ans["state"] != "waiting_browser" {
		t.Fatalf("expired at the password TTL: %v", ans)
	}
	advance(signin.BrowserTTL)
	if ans := w.get(t); ans["state"] != "closed" || ans["error"] != "expired" {
		t.Fatalf("not expired after BrowserTTL: %v", ans)
	}
}

func ptr(r fake.LoginReply) *fake.LoginReply { return &r }
