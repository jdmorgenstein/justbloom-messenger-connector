package service

import (
	"net/http"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
)

// T120 R1 [O6]: the first release offers no PIN step. An account with an
// encrypted backup is ready at once, the backup is never asked for, and a
// pin or skip_pin step changes nothing and reaches no backup call.
func TestThePINStepIsOff(t *testing.T) {
	w := newWorld(t)
	w.fake.Secure().SetBackup(true)
	w.fake.Secure().ScriptPIN(fake.RightPIN())
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	if ans := w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"}); ans["state"] != "ready" {
		t.Fatalf("connected with a backup: %v", ans)
	}
	_, _ = w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "pin", "pin": "222222"})
	_, _ = w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "skip_pin"})
	if n := w.fake.CallCount(fake.CallHasBackup) + w.fake.CallCount(fake.CallSubmitPIN); n != 0 {
		t.Fatalf("%d calls to the encrypted backup", n)
	}
	if pins := w.fake.SubmittedPINs(); len(pins) != 0 {
		t.Fatalf("PINs handed on: %v", pins)
	}
}
