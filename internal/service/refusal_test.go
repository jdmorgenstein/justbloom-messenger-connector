package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// The owner's first real sign-ins (2026-12-12) ended as check_needed, which
// several of Meta's answers share, and the log could not say which. It names
// the answer now; the admin's answer stays the one code.
func TestTheLogSaysWhichAnswerEndedASignIn(t *testing.T) {
	for want, err := range map[string]error{
		`{"event":"messenger_signin_refused","reason":"TextCaptcha"}`:                             &provider.LoginError{Code: provider.ErrCodeTextCaptcha},
		`{"event":"messenger_signin_refused","reason":"Checkpoint"}`:                              &provider.LoginError{Code: provider.ErrCodeCheckpoint},
		`{"event":"messenger_signin_refused","reason":"Challenge","step":"choose_contact_point"}`: &provider.LoginError{Code: provider.ErrCodeChallenge, Step: "choose_contact_point"},
	} {
		w := newWorld(t)
		w.fake.ScriptLogin(fake.PasswordStep(), fake.FailsWith(err))
		w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
		_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"})
		if ans["state"] != "closed" || ans["error"] != "check_needed" {
			t.Fatalf("%v: the admin's answer %v", err, ans)
		}
		if out := w.logs.String(); !strings.Contains(out, want+"\n"+`{"event":"messenger_signin_closed","reason":"check_needed"}`) || strings.Contains(out, "canary") {
			t.Fatalf("the log has no %s:\n%s", want, out)
		}
	}
}

// Meta can take the password and refuse the connection right after it: the log says that too.
func TestTheLogSaysWhenTheFirstConnectIsRefused(t *testing.T) {
	w, ans := signInRefused(t, &provider.LoginError{Code: provider.ErrCodeCheckpoint})
	if ans["error"] != "check_needed" {
		t.Fatalf("the admin's answer %v", ans)
	}
	want := `{"event":"messenger_signin_refused","reason":"Checkpoint","step":"connect"}` + "\n" + `{"event":"messenger_signin_closed","reason":"check_needed"}`
	if out := w.logs.String(); !strings.Contains(out, want) {
		t.Fatalf("the log has no %s:\n%s", want, out)
	}
}
