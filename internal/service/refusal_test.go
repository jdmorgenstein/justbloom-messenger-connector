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
		code := "check_needed"
		if !strings.Contains(want, "Checkpoint") {
			code = "check_unsupported" // facebook.com shows her nothing of it
		}
		if ans["state"] != "closed" || ans["error"] != code {
			t.Fatalf("%v: the admin's answer %v", err, ans)
		}
		if out := w.logs.String(); !strings.Contains(out, want+"\n"+`{"event":"messenger_signin_closed","reason":"`+code+`"}`) || strings.Contains(out, "canary") {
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

// The picture reaches the answer, what she types reaches Meta only, and neither reaches the log.
func TestACaptchaPassesThroughTheService(t *testing.T) {
	w := newWorld(t)
	image, audio := "data:image/png;base64,Q0FOQVJZ", "data:audio/mpeg;base64,U09VTkQ="
	w.fake.ScriptLogin(fake.PasswordStep(), fake.CaptchaStep(image, audio), fake.CaptchaStep(image+"AA", ""), fake.Done("100000000000001", "Ana Advocate"))
	post := func(body map[string]string) map[string]any {
		_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", body)
		return ans
	}
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	ans := post(map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"})
	if c, _ := ans["captcha"].(map[string]any); ans["state"] != "waiting_captcha" || c["image"] != image || c["audio"] != audio {
		t.Fatalf("asked: %v", ans)
	}
	if _, again := w.call(t, http.MethodGet, "/sessions/"+session, nil); again["captcha"] == nil {
		t.Fatalf("opened again: %v", again)
	}
	ans = post(map[string]string{"step": "captcha", "code": "CanaryChars"})
	if c, _ := ans["captcha"].(map[string]any); ans["error"] != "wrong_captcha" || c["image"] != image+"AA" {
		t.Fatalf("a wrong answer: %v", ans)
	}
	if ans = post(map[string]string{"step": "captcha", "code": "right"}); ans["state"] != "ready" || ans["captcha"] != nil {
		t.Fatalf("a right answer: %v", ans)
	}
	rows := w.vault.dump()
	for _, secret := range []string{"CanaryChars", "Q0FOQVJZ", "U09VTkQ"} {
		if strings.Contains(w.logs.String(), secret) || strings.Contains(rows, secret) {
			t.Fatalf("%s was kept", secret)
		}
	}
	if !strings.Contains(w.logs.String(), `{"event":"messenger_signin_step","reason":"captcha"}`) {
		t.Fatalf("the log has no captcha step:\n%s", w.logs.String())
	}
}
