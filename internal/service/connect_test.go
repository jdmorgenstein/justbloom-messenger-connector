package service

import (
	"net/http"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 3: the first connect, right after the sign-in, refused by Meta.

// signInRefused runs the sign-in to its last step with the first connect answering err, and returns that step's answer.
func signInRefused(t *testing.T, err error) (*world, map[string]any) {
	t.Helper()
	w := newWorld(t)
	w.fake.ScriptConnect(err)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.ChooseStep(provider.MethodApp), fake.CodeStep(provider.CodeApp, false), fake.Done("100000000000001", "Ana Advocate"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"})
	w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "choose", "method": "app"})
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "code", "code": "773155"})
	return w, ans
}

// A rate limit at the first connect waits as 8.4 says, the wait kept in s:wait, so a restart does not shorten it.
func TestARateLimitAtTheFirstConnectWaitsInTheVault(t *testing.T) {
	w, ans := signInRefused(t, &provider.LoginError{Code: provider.ErrCodeRateLimited})
	if ans["error"] != "rate_limited" {
		t.Fatalf("answer: %v", ans)
	}
	r, ok := w.waitRow()
	if !ok || !time.UnixMilli(r.Until).After(w.svc.cfg.Now().Add(29*time.Minute)) {
		t.Fatalf("no wait of 30 minutes kept: %v %v", r, ok)
	}
}

// A check or a disabled account at the first connect is told by its own code, and kept as the
// session's needs-a-person state, so nothing connects after a restart even if the sign-in's rows stayed.
func TestACheckOrABlockAtTheFirstConnectIsKept(t *testing.T) {
	for code, want := range map[provider.LoginErrorCode]string{provider.ErrCodeCheckpoint: "check_needed", provider.ErrCodeAccountSuspended: "blocked"} {
		t.Run(want, func(t *testing.T) {
			w, ans := signInRefused(t, &provider.LoginError{Code: code})
			if ans["error"] != want {
				t.Fatalf("answer: %v", ans)
			}
			if got, _ := w.vault.row("s:ended"); got != want {
				t.Fatalf("s:ended %q", got)
			}
			if _, ok := w.vault.row("s:account"); ok {
				t.Fatal("account kept")
			}
		})
	}
}
