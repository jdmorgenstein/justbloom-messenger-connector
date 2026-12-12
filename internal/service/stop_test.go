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

// Once Meta needs a person the import asks nothing more, whether it goes on or fails.
func TestAnImportEndsWithTheSession(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.PINStep = true // the kept PIN code (T194)
	w.svc.cfg.HistoryGap = 20 * time.Millisecond
	w.fake.Secure().SetBackup(true)
	w.fake.Secure().ScriptPIN(fake.RightPIN())
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	pages := make([]provider.HistoryPage, 200)
	w.fake.Secure().AddThread(direct, pages...)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
	w.post(t, map[string]string{"step": "pin", "pin": "222222"})
	waitFor(t, "a page", func() bool { return w.fake.CallCount(fake.CallFetchPage) >= 2 })
	w.fake.PushStop(provider.StopCheckNeeded)
	waitFor(t, "the stop", func() bool {
		_, ok := w.crm.find(func(d map[string]any) bool { return d["state"] == "check_needed" })
		return ok
	})
	time.Sleep(100 * time.Millisecond)
	n := w.fake.CallCount(fake.CallFetchPage)
	time.Sleep(300 * time.Millisecond)
	if now := w.fake.CallCount(fake.CallFetchPage); now != n || now >= 200 {
		t.Fatalf("%d requests, then %d", n, now)
	}
}

// A stop that could not be committed is told as soon as the vault takes it. Nobody else says it a second time.
func TestAStopIsToldOnceTheVaultTakesIt(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.vault.arm(3)
	acked := make(chan bool, 1)
	w.fake.Push(provider.Event{Kind: provider.EventStopped, Stop: provider.StopCheckNeeded, Ack: func(ok bool) { acked <- ok }})
	<-acked
	waitFor(t, "the state", func() bool {
		_, ok := w.crm.find(func(d map[string]any) bool { return d["type"] == "state" && d["state"] == "check_needed" })
		return ok
	})
	n := 0
	for _, d := range w.crm.deliveries() {
		if d["state"] == "check_needed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("told %d times", n)
	}
}

// What Meta asks for right after the sign-in is not lost in "other".
func TestACheckAtTheFirstConnectionIsNamed(t *testing.T) {
	for code, want := range map[provider.LoginErrorCode]string{provider.ErrCodeCheckpoint: "check_needed", provider.ErrCodeRateLimited: "rate_limited", provider.ErrCodeAccountSuspended: "blocked", provider.ErrCodeInboxLoadFailed: "other"} {
		w := newWorld(t)
		w.fake.ScriptConnect(&provider.LoginError{Code: code})
		w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
		w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
		if ans := w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"}); ans["state"] != "closed" || ans["error"] != want {
			t.Fatalf("%s: %v", code, ans)
		}
		if w.fake.CallCount(fake.CallLogout) != 1 || strings.Contains(w.vault.dump(), "l:login") {
			t.Fatal("the new sign-in is still here")
		}
	}
	if closeCode(errors.New("x")) != "other" {
		t.Fatal("an unknown error is other")
	}
}
