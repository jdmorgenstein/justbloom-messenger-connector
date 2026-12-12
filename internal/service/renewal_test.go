package service

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
)

// T120 step 7 (edge cases 6.3, "A renewal"): the renewal signs in inside the account's own session and vault.

var renewed = strings.Repeat("e", 64)

// endedThenRenewed is a session that needed a person (s:ended, s:told kept), stopped and renewed with a new token.
func endedThenRenewed(t *testing.T) (*world, *Session) {
	t.Helper()
	w, old := signedInWithRows(t)
	if err := old.vault.Commit(context.Background(), map[string][]byte{"s:ended": []byte("signed_out"), "s:told": []byte("signed_out")}, nil); err != nil {
		t.Fatal(err)
	}
	old.stop()
	old.prov.Close()
	w.svc.drop(session)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana Advocate"))
	if code, ans := w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": renewed}); code != 200 || ans["state"] != "waiting_password" {
		t.Fatalf("put: %d %v", code, ans)
	}
	if _, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"}); ans["state"] != "ready" {
		t.Fatalf("password: %v", ans)
	}
	return w, old
}

// Parts 3 and 9: the renewal's commit clears the needs-a-person state, and the chats' rows stay.
func TestARenewalClearsTheEndedStateAndKeepsTheChats(t *testing.T) {
	w, _ := endedThenRenewed(t)
	for _, name := range []string{"s:ended", "s:told"} {
		if _, ok := w.vault.row(name); ok {
			t.Errorf("%s kept", name)
		}
	}
	if v, _ := w.vault.row("s:token"); string(v) != renewed {
		t.Error("the token is not the renewal's")
	}
	w.kept(t, "c:t1", "s:in:t1", "s:gap:t1", "s:req:t2")
	if _, ans := w.call(t, http.MethodGet, "/sessions/"+session, nil); ans["state"] != "ready" {
		t.Fatalf("status: %v", ans)
	}
}

// Edge cases 6.3, 4: the old sign-in's authority_changed, however late, never deletes the new sign-in.
func TestTheOldTokensVerdictDeletesNothingOfTheRenewal(t *testing.T) {
	w, old := endedThenRenewed(t)
	if err := w.svc.session(session).vault.Commit(context.Background(), map[string][]byte{"l:login": []byte(`{"new":1}`), "d:device": []byte("new")}, nil); err != nil {
		t.Fatal(err)
	}
	old.forget()
	w.kept(t, "l:login", "d:device", "s:token")
}

// stoppedAndNeedingAPerson is a signed-in session that needs a person (in memory and in the vault), stopped while it
// stays in memory, with one queued delivery that was never posted.
func stoppedAndNeedingAPerson(t *testing.T) (*world, *Session) {
	t.Helper()
	w, old := signedInWithRows(t)
	old.mu.Lock()
	old.ended = "signed_out"
	old.mu.Unlock()
	old.stop()
	old.prov.Close()
	time.Sleep(50 * time.Millisecond) // its goroutines see the stop
	before := len(w.crm.deliveries())
	if err := old.vault.Commit(context.Background(), map[string][]byte{"s:ended": []byte("signed_out"), "s:told": []byte("signed_out"),
		"q:00000000000000000001": []byte(`{"body":{"type":"note","n":1}}`)}, nil); err != nil {
		t.Fatal(err)
	}
	if len(w.crm.deliveries()) != before {
		t.Fatal("posted after the stop")
	}
	return w, old
}

func (w *world) notes() int {
	n := 0
	for _, d := range w.crm.deliveries() {
		if d["type"] == "note" {
			n++
		}
	}
	return n
}

// Edge cases 6.3, 1 and 3: a PUT with a new token on a session in memory that needs a person is a renewal in the same
// session and vault. Until its commit no row changes and nothing is delivered with either token; then the queued
// delivery goes once, with the renewal's token.
func TestARenewalOfASessionInMemoryWaitsForItsCommit(t *testing.T) {
	w, old := stoppedAndNeedingAPerson(t)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana Advocate"))
	rows := w.vault.sorted()
	if code, ans := w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": renewed}); code != 200 || ans["state"] != "waiting_password" {
		t.Fatalf("put: %d %v", code, ans)
	}
	sess := w.svc.session(session)
	if sess == old || !old.stopped() {
		t.Fatal("the old object is still the session")
	}
	time.Sleep(100 * time.Millisecond)
	if w.notes() != 0 {
		t.Fatal("delivered before the renewal's commit")
	}
	if w.vault.sorted() != rows {
		t.Fatal("a row changed before the renewal's commit")
	}
	if _, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"}); ans["state"] != "ready" {
		t.Fatalf("password: %v", ans)
	}
	waitFor(t, "the queued delivery", func() bool { return w.notes() == 1 })
	time.Sleep(50 * time.Millisecond)
	if w.notes() != 1 {
		t.Fatalf("delivered %d times", w.notes())
	}
	if v, _ := w.vault.row("s:token"); string(v) != renewed {
		t.Error("the token is not the renewal's")
	}
	w.kept(t, "c:t1", "s:in:t1", "s:gap:t1", "s:req:t2")
}

// Edge cases 6.3, 1: a renewal done as another Facebook account is refused before any row changes.
func TestARenewalAsAnotherAccountChangesNoRow(t *testing.T) {
	w, _ := stoppedAndNeedingAPerson(t)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000002", "Someone Else"))
	rows := w.vault.sorted()
	if code, ans := w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": renewed}); code != 200 || ans["state"] != "waiting_password" {
		t.Fatalf("put: %d %v", code, ans)
	}
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "other.user@example.test", "password": "CanaryPass-1!"})
	if ans["state"] == "ready" {
		t.Fatalf("password: %v", ans)
	}
	if _, ans = w.call(t, http.MethodGet, "/sessions/"+session, nil); ans["error"] != "wrong_account" {
		t.Fatalf("status: %v", ans)
	}
	time.Sleep(50 * time.Millisecond)
	if w.vault.sorted() != rows {
		t.Fatalf("rows changed:\n%s\n---\n%s", rows, w.vault.sorted())
	}
	if w.notes() != 0 {
		t.Fatal("delivered")
	}
}

// sorted is dump in key order, so two of them compare.
func (v *memVault) sorted() string {
	lines := strings.Split(strings.TrimSuffix(v.dump(), "\n"), "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// Criterion 21: a new sign-in, from the add button, of an account whose row needs "Sign in again" is answered
// needs_renewal; like a duplicate, its new device is signed out.
func TestANeedsRenewalAnswerSignsTheNewDeviceOut(t *testing.T) {
	w := newWorld(t)
	w.crm.answer = func(_, body string) (int, string) {
		if strings.Contains(body, `"ready"`) {
			return http.StatusConflict, "needs_renewal"
		}
		return 0, ""
	}
	w.signIn(t)
	sess := w.svc.session(session)
	waitFor(t, "the stop", sess.stopped)
	if w.fake.CallCount(fake.CallLogout) != 1 {
		t.Fatal("the new device is not signed out")
	}
}
