package signin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

const (
	canaryUser     = "canary.user.7Qx@example.invalid"
	canaryPassword = "canary-pass-Zr81"
	canaryCode     = "736104"
	canaryPIN      = "481516"
)

var t0 = fake.DefaultStart

// rig drives a Machine against the fake, as the session will.
type rig struct {
	t *testing.T
	f *fake.Fake
	m *Machine
}

func newRig(t *testing.T, script ...fake.LoginReply) *rig {
	t.Helper()
	f := fake.New(nil)
	f.ScriptLogin(script...)
	r := &rig{t: t, f: f, m: New(f.Clock().Now())}
	step, err := f.Login(context.Background(), StartInput())
	r.m.Apply(step, err, f.Clock().Now())
	return r
}

// step accepts s and passes its action to the fake.
func (r *rig) step(s Step) Answer {
	r.t.Helper()
	now := r.f.Clock().Now()
	act, err := r.m.Accept(s, now)
	if err != nil {
		r.t.Fatalf("Accept(%s): %v", s, err)
	}
	switch act.Kind {
	case ActionLogin:
		step, perr := r.f.Login(context.Background(), act.Input)
		return r.m.Apply(step, perr, now)
	case ActionPIN:
		res, perr := r.f.History().SubmitPIN(context.Background(), act.PIN)
		return r.m.ApplyPIN(res, perr, now)
	}
	return r.m.Answer()
}

// wait passes the approval wait to the fake.
func (r *rig) wait() Answer {
	r.t.Helper()
	step, err := r.f.Login(context.Background(), WaitInput())
	return r.m.Apply(step, err, r.f.Clock().Now())
}

// connect finishes after StepDone as the session does.
func (r *rig) connect() Answer {
	r.t.Helper()
	return r.m.Connected(r.f.History().HasBackup(context.Background()), r.f.Clock().Now())
}

func password() Step {
	return Step{Name: StepPassword, Username: canaryUser, Password: canaryPassword}
}

func code() Step { return Step{Name: StepCode, Code: canaryCode} }

func want(t *testing.T, got Answer, state State, code Code) {
	t.Helper()
	if got.State != state || got.Error != code {
		t.Fatalf("answer %+v, want state %s error %q", got, state, code)
	}
}

func TestPasswordChoiceCodeConnected(t *testing.T) {
	r := newRig(t,
		fake.PasswordStep(),
		fake.ChooseStep(provider.MethodGoogle, provider.MethodSMS, provider.MethodApp, provider.MethodPasskey),
		fake.CodeStep(provider.CodeApp, true),
		fake.Done("100000000000001", "Advocate Name"),
	)
	want(t, r.m.Answer(), StateWaitingPassword, "")
	a := r.step(password())
	want(t, a, StateWaitingChoice, "")
	if !reflect.DeepEqual(a.Methods, []provider.Method{provider.MethodApp, provider.MethodSMS}) {
		t.Fatalf("methods %v: unsupported ones must be filtered, in the sheet's order", a.Methods)
	}
	a = r.step(Step{Name: StepChoose, Method: provider.MethodApp})
	want(t, a, StateWaitingCode, "")
	if a.CodeKind != provider.CodeApp || !a.AnotherWay {
		t.Fatalf("code step %+v", a)
	}
	a = r.step(code())
	want(t, a, StateStarting, "")
	if a.Account != nil {
		t.Fatal("account shown before the session is committed")
	}
	a = r.connect()
	want(t, a, StateReady, "")
	if a.Account == nil || a.Account.ID != "100000000000001" || a.Account.Name != "Advocate Name" {
		t.Fatalf("account %+v", a.Account)
	}
	in := r.f.Inputs()
	passwords := 0
	for _, i := range in {
		if i.Password == canaryPassword {
			passwords++
		}
	}
	if passwords != 1 || in[1].Username != canaryUser || in[3].Code != canaryCode {
		t.Fatalf("inputs passed on: %d passwords", passwords)
	}
	if len(r.f.ForbiddenCalls()) != 0 {
		t.Fatal("receipt, typing or presence call")
	}
}

func TestCodeKinds(t *testing.T) {
	for kind, wantKind := range map[provider.CodeKind]provider.CodeKind{
		provider.CodeApp: provider.CodeApp, provider.CodeSMS: provider.CodeSMS,
		provider.CodeWhatsApp: provider.CodeWhatsApp, provider.CodeBackup: provider.CodeBackup,
		provider.CodeOther: provider.CodeOther, "email": provider.CodeOther, "": provider.CodeOther,
	} {
		r := newRig(t, fake.PasswordStep(), fake.CodeStep(kind, false))
		a := r.step(password())
		want(t, a, StateWaitingCode, "")
		if a.CodeKind != wantKind || a.AnotherWay {
			t.Fatalf("%q: %+v", kind, a)
		}
	}
}

// [O2] No caps of Just Bloom's own: ten wrong passwords, ten wrong codes and
// ten returns of one step kind each reach the fake and end nothing.
func TestTenWrongPasswordsEndNothing(t *testing.T) {
	steps := []fake.LoginReply{fake.PasswordStep()}
	for i := 0; i < 10; i++ {
		steps = append(steps, fake.PasswordStep())
	}
	r := newRig(t, append(steps, fake.Done("1", "A"))...)
	for i := 0; i < 10; i++ {
		want(t, r.step(password()), StateWaitingPassword, CodeWrongPassword)
	}
	want(t, r.step(password()), StateStarting, "")
}

func TestTenWrongCodesEndNothing(t *testing.T) {
	steps := []fake.LoginReply{fake.PasswordStep(), fake.CodeStep(provider.CodeSMS, false)}
	for i := 0; i < 10; i++ {
		steps = append(steps, fake.CodeStep(provider.CodeSMS, false))
	}
	r := newRig(t, append(steps, fake.Done("1", "A"))...)
	want(t, r.step(password()), StateWaitingCode, "")
	for i := 0; i < 10; i++ {
		want(t, r.step(code()), StateWaitingCode, CodeWrongCode)
	}
	want(t, r.step(code()), StateStarting, "")
}

func TestTryAnotherWayTenTimesEndsNothing(t *testing.T) {
	steps := []fake.LoginReply{fake.PasswordStep(), fake.ChooseStep(provider.MethodApp, provider.MethodSMS), fake.CodeStep(provider.CodeApp, true)}
	for i := 0; i < 10; i++ {
		steps = append(steps, fake.ChooseStep(provider.MethodApp, provider.MethodSMS), fake.CodeStep(provider.CodeSMS, true))
	}
	r := newRig(t, append(steps, fake.Done("1", "A"))...)
	want(t, r.step(password()), StateWaitingChoice, "")
	want(t, r.step(Step{Name: StepChoose, Method: provider.MethodApp}), StateWaitingCode, "")
	for i := 0; i < 10; i++ {
		if !r.m.Answer().AnotherWay {
			t.Fatalf("Try another way not offered at round %d", i)
		}
		want(t, r.step(Step{Name: StepAnotherWay}), StateWaitingChoice, "")
		want(t, r.step(Step{Name: StepChoose, Method: provider.MethodSMS}), StateWaitingCode, "")
	}
	want(t, r.step(code()), StateStarting, "")
}

func TestWrongAnswersDoNotCountAsRepeats(t *testing.T) {
	// One code step and two wrong codes is three code steps, but only one
	// without a wrong-answer reason: each wrong one is wrong_code.
	r := newRig(t, fake.PasswordStep(), fake.CodeStep(provider.CodeApp, false),
		fake.CodeStep(provider.CodeApp, false), fake.CodeStep(provider.CodeApp, false), fake.Done("1", "A"))
	r.step(password())
	want(t, r.step(code()), StateWaitingCode, CodeWrongCode)
	want(t, r.step(code()), StateWaitingCode, CodeWrongCode)
	want(t, r.step(code()), StateStarting, "")
}

func TestSecretsOnlyInTheStepThatAsks(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.CodeStep(provider.CodeApp, false))
	before := len(r.f.Calls())
	for _, s := range []Step{code(), {Name: StepPIN, PIN: canaryPIN}, {Name: StepChoose, Method: provider.MethodApp}, {Name: StepAnotherWay}, {Name: StepSkipPIN}, {Name: "bogus"}} {
		act, err := r.m.Accept(s, t0)
		var se *StepError
		if !errors.As(err, &se) || se.Code != CodeWrongStep || se.Status != http.StatusConflict || act.Kind != ActionNone || act.PIN != "" || act.Input.Code != "" {
			t.Fatalf("%s in waiting_password: %v %v", s, act, err)
		}
	}
	want(t, r.m.Answer(), StateWaitingPassword, "")
	r.step(password())
	if _, err := r.m.Accept(password(), t0); err == nil {
		t.Fatal("password accepted in waiting_code")
	}
	if _, err := r.m.Accept(Step{Name: StepAnotherWay}, t0); err == nil {
		t.Fatal("another way accepted when Meta does not allow it")
	}
	if got := len(r.f.Calls()) - before; got != 1 {
		t.Fatalf("%d calls reached the fake, want only the password step", got)
	}
	r.m.Close(CodeOther)
	if _, err := r.m.Accept(code(), t0); err == nil {
		t.Fatal("code accepted after close")
	}
}

func TestInvalidSteps(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.ChooseStep(provider.MethodApp))
	cases := []struct {
		step  Step
		field string
	}{
		{Step{Name: StepPassword, Username: "  ", Password: "x"}, "username"},
		{Step{Name: StepPassword, Username: "a", Password: ""}, "password"},
		{Step{Name: StepPassword, Username: "a", Password: strings.Repeat("x", 257)}, "password"},
	}
	for _, c := range cases {
		_, err := r.m.Accept(c.step, t0)
		var se *StepError
		if !errors.As(err, &se) || se.Code != CodeInvalid || se.Status != http.StatusBadRequest || se.Field != c.field {
			t.Fatalf("%s: %v", c.step, err)
		}
	}
	r.step(password())
	if _, err := r.m.Accept(Step{Name: StepChoose, Method: provider.MethodSMS}, t0); err == nil {
		t.Fatal("a method Meta did not offer was accepted")
	}
	if _, err := r.m.Accept(Step{Name: StepChoose, Method: provider.MethodGoogle}, t0); err == nil {
		t.Fatal("an unsupported method was accepted")
	}
}

func TestErrorTable(t *testing.T) {
	cases := []struct {
		err   error
		state State
		code  Code
	}{
		{&provider.LoginError{Code: provider.ErrCodeAFADStopped}, StateClosed, CodeNotApproved},
		{&provider.LoginError{Code: provider.ErrCodeCheckpoint}, StateClosed, CodeCheckNeeded},
		{&provider.LoginError{Code: provider.ErrCodeChallenge}, StateClosed, CodeCheckNeeded},
		{&provider.LoginError{Code: provider.ErrCodeChallenge, Step: "choose_contact_point"}, StateClosed, CodeCheckUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeConsent}, StateClosed, CodeCheckNeeded},
		{&provider.LoginError{Code: provider.ErrCodeReCaptcha}, StateClosed, CodeCheckUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeTextCaptcha}, StateClosed, CodeCheckUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeSilentCaptcha}, StateClosed, CodeCheckUnsupported},
		{&provider.LoginError{Code: provider.ErrCodePasswordResetRequired}, StateClosed, CodeCheckNeeded},
		{&provider.LoginError{Code: provider.ErrCodeAccountRecovery}, StateClosed, CodeCheckNeeded},
		{&provider.LoginError{Code: provider.ErrCodeMandatoryOAuth}, StateClosed, CodeMethodUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeMandatoryPasskey}, StateClosed, CodeMethodUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeNoSupportedMFA}, StateClosed, CodeMethodUnsupported},
		{&provider.LoginError{Code: provider.ErrCodeNoSMSAvailable}, StateClosed, CodeMethodUnsupported},
		{&provider.LoginError{Code: provider.ErrCodePhoneNumber}, StateWaitingPassword, CodePhoneNumber},
		{&provider.LoginError{Code: provider.ErrCodeInvalidUsername}, StateWaitingPassword, CodeWrongUsername},
		{&provider.LoginError{Code: provider.ErrCodeRateLimited}, StateClosed, CodeRateLimited},
		{&provider.LoginError{Code: provider.ErrCodeAccountSuspended}, StateClosed, CodeBlocked},
		{&provider.LoginError{Code: provider.ErrCodeTokenExchange}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeTokenInvalidated}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeMissingCookies}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeUninformative}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeUnknown}, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeHistoryPINLimit}, StateClosed, CodeOther},
		{&provider.LoginError{Code: "SomethingNew"}, StateClosed, CodeOther},
		{errors.New("anything else"), StateClosed, CodeOther},
		{provider.ErrLoginCancelled, StateClosed, CodeOther},
		{&provider.LoginError{Code: provider.ErrCodeClientHTTPFailed}, StateWaitingPassword, CodeUnreachable},
		{provider.ErrUnreachable, StateWaitingPassword, CodeUnreachable},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), StateWaitingPassword, CodeUnreachable},
		{fmt.Errorf("wrapped: %w", &provider.LoginError{Code: provider.ErrCodeRateLimited}), StateClosed, CodeRateLimited},
	}
	for _, c := range cases {
		t.Run(c.err.Error(), func(t *testing.T) {
			r := newRig(t, fake.PasswordStep(), fake.FailsWith(c.err))
			want(t, r.step(password()), c.state, c.code)
		})
	}
}

func TestPhoneNumberThenWrongPassword(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.Fails(provider.ErrCodePhoneNumber), fake.PasswordStep())
	want(t, r.step(Step{Name: StepPassword, Username: "+1 555 0100", Password: canaryPassword}), StateWaitingPassword, CodePhoneNumber)
	want(t, r.step(password()), StateWaitingPassword, CodeWrongPassword)
}

func TestNoSupportedMethodLeft(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.ChooseStep(provider.MethodGoogle, provider.MethodPasskey))
	want(t, r.step(password()), StateClosed, CodeMethodUnsupported)
}

func TestApprovalApproved(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.ApprovalStep(true), fake.Awaiting(fake.Done("1", "A")))
	a := r.step(password())
	want(t, a, StateWaitingApproval, "")
	if !a.AnotherWay {
		t.Fatal("anotherWay should follow CanCancel")
	}
	r.f.Approve()
	want(t, r.wait(), StateStarting, "")
	want(t, r.connect(), StateReady, "")
}

func TestApprovalDenied(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.ApprovalStep(false), fake.Awaiting(fake.Done("1", "A")))
	if a := r.step(password()); a.AnotherWay {
		t.Fatal("anotherWay without CanCancel")
	}
	r.f.Deny()
	want(t, r.wait(), StateClosed, CodeNotApproved)
}

func TestApprovalExpiresAfterTenMinutes(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.ApprovalStep(true))
	r.step(password())
	r.f.Clock().Advance(ApprovalTTL - time.Second)
	want(t, r.m.Tick(r.f.Clock().Now()), StateWaitingApproval, "")
	r.f.Clock().Advance(time.Second)
	want(t, r.m.Tick(r.f.Clock().Now()), StateClosed, CodeExpired)
	// A late approval changes nothing.
	want(t, r.m.Apply(provider.LoginStep{Kind: provider.StepDone, Account: provider.Account{ID: "1"}}, nil, r.f.Clock().Now()), StateClosed, CodeExpired)
}

func TestPendingStepExpires(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.CodeStep(provider.CodeSMS, false))
	r.step(password())
	r.f.Clock().Advance(PendingTTL)
	want(t, r.m.Tick(r.f.Clock().Now()), StateClosed, CodeExpired)
}

func pinRig(t *testing.T, replies ...fake.PINReply) *rig {
	t.Helper()
	r := newRig(t, fake.PasswordStep(), fake.Done("1", "A"))
	r.f.Secure().SetBackup(true)
	r.f.Secure().ScriptPIN(replies...)
	r.step(password())
	want(t, r.connect(), StateConnectedPIN, "")
	return r
}

func pin() Step { return Step{Name: StepPIN, PIN: canaryPIN} }

func TestNoBackupMeansNoPINStep(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.Done("1", "A"))
	r.step(password())
	want(t, r.connect(), StateReady, "")
	if _, err := r.m.Accept(pin(), t0); err == nil {
		t.Fatal("PIN accepted with no backup")
	}
}

func TestRightPIN(t *testing.T) {
	r := pinRig(t, fake.RightPIN())
	a := r.step(pin())
	want(t, a, StateReady, "")
	if a.Account == nil {
		t.Fatal("ready without the account")
	}
}

// [O2] Meta's count is shown after each wrong PIN while Meta still counts;
// Just Bloom stops only when Meta does (a count of 0 or none, or HistoryPINLimit).
func TestWrongPINShowsMetasCount(t *testing.T) {
	r := pinRig(t, fake.WrongPIN(9), fake.WrongPIN(8), fake.WrongPIN(2), fake.WrongPIN(1), fake.WrongPIN(0))
	for _, left := range []int{9, 8, 2, 1} {
		a := r.step(pin())
		want(t, a, StateConnectedPIN, CodeWrongPIN)
		if a.PINTriesLeft != left {
			t.Fatalf("pinTriesLeft %d, want %d", a.PINTriesLeft, left)
		}
	}
	a := r.step(pin())
	want(t, a, StateReady, CodePINStopped)
	if a.PINTriesLeft != 0 {
		t.Fatal("pinTriesLeft shown after the PIN step ended")
	}
	if _, err := r.m.Accept(pin(), t0); err == nil {
		t.Fatal("a PIN was accepted after Meta's count reached 0")
	}
	if got := len(r.f.SubmittedPINs()); got != 5 {
		t.Fatalf("%d PINs reached the fake", got)
	}
}

func TestPINStopsOnlyWhenMetasCountEnds(t *testing.T) {
	for _, left := range []int{4, 3, 1, 0, -1} {
		r := pinRig(t, fake.WrongPIN(left))
		a := r.step(pin())
		if left > 0 {
			want(t, a, StateConnectedPIN, CodeWrongPIN)
		} else {
			want(t, a, StateReady, CodePINStopped)
		}
	}
}

func TestHistoryPINLimit(t *testing.T) {
	r := pinRig(t, fake.PINLimit())
	want(t, r.step(pin()), StateReady, CodePINStopped)
}

func TestPINUnreachableKeepsTheStep(t *testing.T) {
	r := pinRig(t, fake.PINReply{Err: provider.ErrUnreachable})
	want(t, r.step(pin()), StateConnectedPIN, CodeUnreachable)
}

func TestSkipPIN(t *testing.T) {
	r := pinRig(t)
	want(t, r.step(Step{Name: StepSkipPIN}), StateReady, "")
	if r.f.CallCount(fake.CallSubmitPIN) != 0 {
		t.Fatal("skip submitted a PIN")
	}
}

func TestInvalidPIN(t *testing.T) {
	r := pinRig(t)
	for _, p := range []string{"", "12345", "1234567", "12a456", " 123456"} {
		_, err := r.m.Accept(Step{Name: StepPIN, PIN: p}, t0)
		var se *StepError
		if !errors.As(err, &se) || se.Code != CodeInvalid || se.Field != "pin" {
			t.Fatalf("%q: %v", p, err)
		}
	}
}

func TestPINStepLeftOpenIsSkip(t *testing.T) {
	r := pinRig(t)
	r.f.Clock().Advance(PendingTTL)
	want(t, r.m.Tick(r.f.Clock().Now()), StateReady, "")
	r2 := pinRig(t)
	want(t, r2.m.Close(CodeOther), StateReady, "")
}

func TestSecretsNeverPrint(t *testing.T) {
	s := Step{Name: StepPassword, Username: canaryUser, Password: canaryPassword, Code: canaryCode, PIN: canaryPIN}
	a := Action{Kind: ActionPIN, PIN: canaryPIN, Input: provider.LoginInput{Kind: provider.InputPassword, Username: canaryUser, Password: canaryPassword, Code: canaryCode}}
	out := fmt.Sprintf("%v %+v %#v %s %v %+v %#v %s %v %+v %#v", s, s, s, &s, a, a, a, a.Input, a.Input, a.Input, a.Input)
	for _, secret := range []string{canaryUser, canaryPassword, canaryCode, canaryPIN} {
		if strings.Contains(out, secret) {
			t.Fatalf("printed a secret: %s", out)
		}
	}
	err := (&StepError{Code: CodeInvalid, Field: "password"}).Error()
	if strings.Contains(err, canaryPassword) {
		t.Fatal("error holds a secret")
	}
}

const picture, sound = "data:image/png;base64,AAAA", "data:audio/mpeg;base64,BBBB"

// The owner's sign-in of 2026-12-12: Meta asks for its text captcha after the password.
func TestACaptchaIsShownAnsweredAndAskedAgain(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.CaptchaStep(picture, sound), fake.CaptchaStep(picture+"2", ""), fake.CodeStep(provider.CodeApp, false))
	ans := r.step(password())
	want(t, ans, StateWaitingCaptcha, "")
	if ans.Captcha == nil || *ans.Captcha != (provider.Captcha{Image: picture, Audio: sound}) {
		t.Fatalf("captcha %v", ans.Captcha)
	}
	for _, typed := range []string{"", "   ", strings.Repeat("a", 33), "a\nb"} {
		var se *StepError
		if _, err := r.m.Accept(Step{Name: StepCaptcha, Code: typed}, t0); !errors.As(err, &se) || se.Code != CodeInvalid || se.Field != "code" {
			t.Fatalf("%q: %v", typed, err)
		}
	}
	if _, err := r.m.Accept(Step{Name: StepCode, Code: "123456"}, t0); err == nil {
		t.Fatal("a security code answered the captcha")
	}
	ans = r.step(Step{Name: StepCaptcha, Code: " x7Kp2 "})
	want(t, ans, StateWaitingCaptcha, CodeWrongCaptcha)
	if ans.Captcha.Image != picture+"2" || ans.Captcha.Audio != "" {
		t.Fatalf("the new picture: %v", ans.Captcha)
	}
	ans = r.step(Step{Name: StepCaptcha, Code: "right"})
	want(t, ans, StateWaitingCode, "")
	if ans.Captcha != nil {
		t.Fatal("the picture outlived its step")
	}
	var typed []string
	for _, in := range r.f.Inputs() {
		if in.Kind == provider.InputCaptcha {
			typed = append(typed, in.Code)
		}
	}
	if strings.Join(typed, ",") != "x7Kp2,right" {
		t.Fatalf("typed %v", typed)
	}
}

func TestACaptchaLeftOpenExpires(t *testing.T) {
	r := newRig(t, fake.PasswordStep(), fake.CaptchaStep(picture, ""))
	want(t, r.step(password()), StateWaitingCaptcha, "")
	want(t, r.m.Tick(t0.Add(PendingTTL)), StateClosed, CodeExpired)
}
