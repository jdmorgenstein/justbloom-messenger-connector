package service

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// importWorld signs in with a PIN and a backup of one chat of many pages; fail scripts the backup before the import.
func importWorld(t *testing.T, fail func(h *fake.SecureHistory)) *world {
	t.Helper()
	w := newWorld(t)
	w.svc.cfg.PINStep = true // the kept PIN code (T194)
	w.svc.cfg.HistoryGap = 5 * time.Millisecond
	w.fake.Secure().SetBackup(true)
	w.fake.Secure().ScriptPIN(fake.RightPIN())
	w.fake.Secure().AddThread(fake.DirectThread("200000000000001", "200000000000001", "Carla"), make([]provider.HistoryPage, 50)...)
	fail(w.fake.Secure())
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
	w.post(t, map[string]string{"step": "pin", "pin": "222222"})
	return w
}

// Step 3: an import that Meta answers with a needs-a-person error ends with that state, and asks nothing more.
func TestAnImportEndsWithANeedsAPersonState(t *testing.T) {
	for name, c := range map[string]struct {
		fail func(h *fake.SecureHistory)
		want string
	}{
		"threads signed out": {func(h *fake.SecureHistory) {
			h.FailThreads(&provider.LoginError{Code: provider.ErrCodeTokenInvalidated})
		}, "signed_out"},
		"page check":   {func(h *fake.SecureHistory) { h.FailPages(&provider.LoginError{Code: provider.ErrCodeCheckpoint}) }, "check_needed"},
		"page blocked": {func(h *fake.SecureHistory) { h.FailPages(&provider.LoginError{Code: provider.ErrCodeAccountSuspended}) }, "blocked"},
	} {
		w := importWorld(t, c.fail)
		waitFor(t, name, func() bool { return w.told(c.want) == 1 })
		if ended, _ := w.vault.row("s:ended"); ended != c.want {
			t.Fatalf("%s: s:ended %q", name, ended)
		}
		n := w.fake.CallCount(fake.CallFetchPage) + w.fake.CallCount(fake.CallThreads)
		time.Sleep(100 * time.Millisecond)
		if now := w.fake.CallCount(fake.CallFetchPage) + w.fake.CallCount(fake.CallThreads); now != n {
			t.Fatalf("%s: %d requests, then %d", name, n, now)
		}
	}
}

// Step 3: a limit in the import waits, kept in s:wait, and asks nothing during the wait; another error is retried.
func TestAnImportLimitWaitsAndAnErrorIsRetried(t *testing.T) {
	w := importWorld(t, func(h *fake.SecureHistory) { h.FailPages(&provider.LoginError{Code: provider.ErrCodeRateLimited}) })
	waitFor(t, "the wait row", func() bool { _, ok := w.waitRow(); return ok })
	n := w.fake.CallCount(fake.CallFetchPage)
	time.Sleep(100 * time.Millisecond)
	if now := w.fake.CallCount(fake.CallFetchPage); now != n {
		t.Fatalf("asked during the wait: %d, then %d", n, now)
	}
	if w.told("rate_limited") != 0 {
		t.Fatal("a limit is no needs-a-person state")
	}
	w = importWorld(t, func(h *fake.SecureHistory) { h.FailPages(errors.New("x"), errors.New("y")) })
	waitFor(t, "the import goes on", func() bool { return w.fake.CallCount(fake.CallFetchPage) >= 5 })
}

// Step 3, 6.3 on the service's side: a 401, 415 or 418 (the provider asks for a reconnect) deletes no d: row
// and states nothing; a 403 or 406 (signed_out) deletes nothing and stops; a 402 (a wait) is kept and waited out.
func TestTheEncryptedConnectionsAnswersOnTheServicesSide(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.MinFullReconnect = time.Millisecond
	w.signIn(t)
	_ = w.vault.Commit(nil, map[string][]byte{"l:login": []byte("{}"), "d:device": []byte("dev"), "d:identity:1": []byte("k")}, nil)
	n := w.connects()
	w.fake.Push(provider.Event{Kind: provider.EventReconnect})
	waitFor(t, "the reconnect", func() bool { return w.connects() > n })
	w.kept(t, "d:device", "d:identity:1", "l:login")
	if w.told("signed_out") != 0 {
		t.Fatal("a reconnect told a state")
	}

	w.fake.Push(provider.Event{Kind: provider.EventWait, Wait: time.Hour})
	waitFor(t, "the wait row", func() bool { r, ok := w.waitRow(); return ok && r.Until > 0 })
	n = w.connects()
	time.Sleep(80 * time.Millisecond)
	if w.connects() != n {
		t.Fatal("connected during a 402's wait")
	}

	w.fake.PushStop(provider.StopSignedOut)
	waitFor(t, "signed_out", func() bool { return w.told("signed_out") == 1 })
	w.kept(t, "d:device", "d:identity:1", "l:login")
	if got := w.svc.session(session).status()["state"]; got != "signed_out" {
		t.Fatalf("state %v", got)
	}
}

// Step 3 ("A row that cannot be opened"): with l:login, a d: row, s:account or s:token unreadable the session is
// restored, stays open, connects not and answers signed_out. Another unreadable row stops nothing.
func TestAnUnreadableSignInRowAnswersSignedOut(t *testing.T) {
	for name, key := range map[string]string{
		"l:login":   "key:l:login",
		"d: row":    "d:" + strings.Repeat("ab", 32), // the real vault's key keeps the prefix
		"s:account": "key:s:account",
		"s:token":   "key:s:token",
	} {
		w := newWorld(t)
		w.signIn(t)
		if row := strings.TrimPrefix(key, "key:"); row != key {
			_ = w.vault.Commit(nil, nil, []string{row})
		}
		w.vault.opened = []string{key}
		n := w.connects()
		sess := w.restart()
		if sess == nil {
			t.Fatalf("%s: the session was not kept open", name)
		}
		time.Sleep(60 * time.Millisecond)
		if got := sess.status()["state"]; got != "signed_out" || w.connects() != n {
			t.Fatalf("%s: state %v, %d connects after %d", name, got, w.connects(), n)
		}
		if code, ans := w.call(t, http.MethodGet, "/sessions/"+session, nil); code != 200 || ans["state"] != "signed_out" {
			t.Fatalf("%s: GET %d %v", name, code, ans)
		}
	}
	w := newWorld(t)
	w.signIn(t)
	w.vault.opened = []string{"key:c:200000000000001"}
	n := w.connects()
	sess := w.restart()
	waitFor(t, "a connect", func() bool { return w.connects() > n })
	if got := sess.status()["state"]; got == "signed_out" {
		t.Fatal("an unreadable cursor signed the account out")
	}
}
