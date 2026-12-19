// Package signin is the sign-in state machine of T120 edge cases 7.3: it
// maps messagix's steps and errors (through provider.LoginStep and
// provider.LoginError) to the connector's answers {state, error, methods,
// codeKind, anotherWay, pinTriesLeft}.
//
// It is pure: it calls nothing and keeps no secret. The session asks Accept
// whether a step may be passed on (codes, passwords and PINs are accepted
// only in the step that asks for them; anything else is a 409 wrong_step and
// nothing reaches messagix), makes the provider call itself, and feeds the
// outcome back with Apply, Connected or ApplyPIN. Time comes in as arguments,
// so tests drive it with a fake clock. A Machine is not safe for concurrent
// use; the session serialises its steps.
package signin

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Timeouts. Just Bloom has no caps of its own on sign-ins, only Meta's rules
// (edge cases 8.4, owner decision 2026-12-10 [O2]).
const (
	PendingTTL  = 10 * time.Minute
	ApprovalTTL = 10 * time.Minute
	// BrowserTTL is how long a sign-in in the remote browser (T368) may wait for its handoff: the browser's
	// 40 minutes open, plus slack for the handoff itself.
	BrowserTTL      = 45 * time.Minute
	MaxSecretLength = 256
)

// State is the connector state of edge cases 7.1.
type State string

// States a sign-in passes through. signed_out, check_needed and blocked
// belong to a connected session, not to this machine.
const (
	StateStarting        State = "starting"
	StateWaitingPassword State = "waiting_password"
	StateWaitingChoice   State = "waiting_choice"
	StateWaitingCode     State = "waiting_code"
	StateWaitingCaptcha  State = "waiting_captcha"
	StateWaitingApproval State = "waiting_approval"
	StateWaitingBrowser  State = "waiting_browser" // T368: the person signs in on facebook.com in the remote browser
	StateConnectedPIN    State = "connected_pin"
	StateReady           State = "ready"
	StateClosed          State = "closed"
)

// Code is an error code of edge cases 7.3 and 8.2.
type Code string

// Error codes.
const (
	CodeWrongPassword     Code = "wrong_password"
	CodeWrongCode         Code = "wrong_code"
	CodeWrongUsername     Code = "wrong_username"
	CodePhoneNumber       Code = "phone_number"
	CodeNotApproved       Code = "not_approved"
	CodeWrongCaptcha      Code = "wrong_captcha"
	CodeCheckNeeded       Code = "check_needed"
	CodeCheckUnsupported  Code = "check_unsupported" // a check of Meta's that only this sign-in shows, and Just Bloom cannot
	CodeMethodUnsupported Code = "method_unsupported"
	CodeRateLimited       Code = "rate_limited"
	CodeBlocked           Code = "blocked"
	CodeOther             Code = "other"
	CodeUnreachable       Code = "unreachable"
	CodeExpired           Code = "expired"
	CodeWrongPIN          Code = "wrong_pin"
	CodePINStopped        Code = "pin_stopped"
	CodeWrongStep         Code = "wrong_step"
	CodeInvalid           Code = "invalid"
	CodeWrongAccount      Code = "wrong_account" // a renewal signed in as another Facebook account
)

// Answer is the connector's answer for GET and POST /sessions/<uuid>.
type Answer struct {
	State        State             `json:"state"`
	Error        Code              `json:"error,omitempty"`
	Methods      []provider.Method `json:"methods,omitempty"`
	CodeKind     provider.CodeKind `json:"codeKind,omitempty"`
	AnotherWay   bool              `json:"anotherWay,omitempty"`
	PINTriesLeft int               `json:"pinTriesLeft,omitempty"`
	Account      *provider.Account `json:"account,omitempty"`
	Captcha      *provider.Captcha `json:"captcha,omitempty"`
}

// StepName is the `step` of a sign-in body (edge cases 7.1).
type StepName string

// Step names.
const (
	StepPassword   StepName = "password"
	StepChoose     StepName = "choose"
	StepCode       StepName = "code"
	StepCaptcha    StepName = "captcha"
	StepAnotherWay StepName = "another_way"
	StepPIN        StepName = "pin"
	StepSkipPIN    StepName = "skip_pin"
)

// Step is one sign-in body. Its secrets never print: see String and GoString.
type Step struct {
	Name     StepName
	Username string
	Password string
	Method   provider.Method
	Code     string
	PIN      string
}

// String names the step only.
func (s Step) String() string { return "signin.Step{" + string(s.Name) + "}" }

// GoString is String.
func (s Step) GoString() string { return s.String() }

// StepError is a refusal: nothing was passed on.
type StepError struct {
	Code   Code
	Status int
	Field  string // for invalid: username, password, method, code or pin
}

func (e *StepError) Error() string { return "signin: " + string(e.Code) }

// ActionKind says what the session does with an accepted step.
type ActionKind int

// Action kinds.
const (
	ActionNone  ActionKind = iota // nothing to pass on (skip_pin)
	ActionLogin                   // call Provider.Login with Input, then Apply
	ActionPIN                     // call History.SubmitPIN with PIN, then ApplyPIN
)

// Action is what an accepted step asks the session to do.
type Action struct {
	Kind  ActionKind
	Input provider.LoginInput
	PIN   string
}

// String never shows the PIN or the input's secrets.
func (a Action) String() string { return "signin.Action{" + a.Input.String() + "}" }

// GoString is String.
func (a Action) GoString() string { return a.String() }

var (
	pinPattern  = regexp.MustCompile(`^[0-9]{6}$`)
	codePattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z -]{0,31}$`)
	// What she typed from the picture: Meta judges it.
	captchaPattern = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,32}$`)
)

// Machine is one sign-in.
type Machine struct {
	state      State
	err        Code
	methods    []provider.Method
	codeKind   provider.CodeKind
	anotherWay bool
	captcha    provider.Captcha
	pinTries   int
	account    *provider.Account
	finishing  bool // messagix said done; waiting for Connected

	answered provider.StepKind // the step kind the last passed-on answer replied to

	lastStepAt    time.Time
	approvalSince time.Time
}

// New starts a sign-in at now, in state starting.
func New(now time.Time) *Machine {
	return &Machine{state: StateStarting, lastStepAt: now}
}

// StartInput is the first Login call's input; its result goes to Apply.
func StartInput() provider.LoginInput { return provider.LoginInput{Kind: provider.InputStart} }

// WaitInput is the input for the call that waits out an approval.
func WaitInput() provider.LoginInput { return provider.LoginInput{Kind: provider.InputWait} }

// Web starts a sign-in on facebook.com's own page in the remote browser (T368): no step of Messenger Lite's
// is asked for, and only the browser's handoff (Apply with a StepDone, or its error) moves it on.
func (m *Machine) Web(now time.Time) Answer {
	if m.state == StateStarting && !m.finishing {
		m.state, m.err, m.lastStepAt = StateWaitingBrowser, "", now
	}
	return m.Answer()
}

// WaitingBrowser is whether the sign-in waits for the remote browser's handoff.
func (m *Machine) WaitingBrowser() bool { return m.state == StateWaitingBrowser }

// State is the current state.
func (m *Machine) State() State { return m.state }

// Answer is the current answer.
func (m *Machine) Answer() Answer {
	a := Answer{State: m.state, Error: m.err}
	switch m.state {
	case StateWaitingChoice:
		a.Methods = append([]provider.Method(nil), m.methods...)
	case StateWaitingCode:
		a.CodeKind = m.codeKind
		a.AnotherWay = m.anotherWay
	case StateWaitingCaptcha:
		captcha := m.captcha
		a.Captcha = &captcha
	case StateWaitingApproval:
		a.AnotherWay = m.anotherWay
	case StateConnectedPIN:
		a.PINTriesLeft = m.pinTries
	}
	if m.account != nil && (m.state == StateConnectedPIN || m.state == StateReady) {
		account := *m.account
		a.Account = &account
	}
	return a
}

func (m *Machine) allows(name StepName) bool {
	switch name {
	case StepPassword:
		return m.state == StateWaitingPassword
	case StepChoose:
		return m.state == StateWaitingChoice
	case StepCode:
		return m.state == StateWaitingCode
	case StepCaptcha:
		return m.state == StateWaitingCaptcha
	case StepAnotherWay:
		return (m.state == StateWaitingCode || m.state == StateWaitingApproval) && m.anotherWay
	case StepPIN, StepSkipPIN:
		return m.state == StateConnectedPIN
	}
	return false
}

func invalid(field string) error {
	return &StepError{Code: CodeInvalid, Status: http.StatusBadRequest, Field: field}
}

// Accept checks a step against the state. A step the state does not ask for
// is a 409 wrong_step; a malformed one is a 400 invalid with its field.
// Either way nothing is passed on and the state is unchanged.
func (m *Machine) Accept(s Step, now time.Time) (Action, error) {
	if !m.allows(s.Name) {
		return Action{}, &StepError{Code: CodeWrongStep, Status: http.StatusConflict}
	}
	var in provider.LoginInput
	switch s.Name {
	case StepPassword:
		username := strings.TrimSpace(s.Username)
		if username == "" || len(username) > MaxSecretLength {
			return Action{}, invalid("username")
		}
		if s.Password == "" || len(s.Password) > MaxSecretLength {
			return Action{}, invalid("password")
		}
		in = provider.LoginInput{Kind: provider.InputPassword, Username: username, Password: s.Password}
	case StepChoose:
		if !m.offered(s.Method) {
			return Action{}, invalid("method")
		}
		in = provider.LoginInput{Kind: provider.InputChoose, Method: s.Method}
	case StepCode:
		code := strings.TrimSpace(s.Code)
		if !codePattern.MatchString(code) {
			return Action{}, invalid("code")
		}
		in = provider.LoginInput{Kind: provider.InputCode, Code: code}
	case StepCaptcha:
		typed := strings.TrimSpace(s.Code)
		if !captchaPattern.MatchString(typed) {
			return Action{}, invalid("code")
		}
		in = provider.LoginInput{Kind: provider.InputCaptcha, Code: typed}
	case StepAnotherWay:
		in = provider.LoginInput{Kind: provider.InputAnotherWay}
	case StepPIN:
		if !pinPattern.MatchString(s.PIN) {
			return Action{}, invalid("pin")
		}
		m.lastStepAt, m.err = now, ""
		return Action{Kind: ActionPIN, PIN: s.PIN}, nil
	case StepSkipPIN:
		m.lastStepAt, m.err = now, ""
		m.state = StateReady
		return Action{Kind: ActionNone}, nil
	}
	m.answered = answeredKind(s.Name)
	m.lastStepAt, m.err = now, ""
	return Action{Kind: ActionLogin, Input: in}, nil
}

// answeredKind is the step kind a step answers, for wrong-answer detection.
// another_way answers nothing: what follows is a new step, not a verdict.
func answeredKind(name StepName) provider.StepKind {
	switch name {
	case StepPassword:
		return provider.StepPassword
	case StepChoose:
		return provider.StepChoose
	case StepCode:
		return provider.StepCode
	case StepCaptcha:
		return provider.StepCaptcha
	}
	return ""
}

func (m *Machine) offered(method provider.Method) bool {
	for _, o := range m.methods {
		if o == method {
			return true
		}
	}
	return false
}

// Apply feeds the outcome of a Login call (StartInput, WaitInput or an
// accepted step's Input).
func (m *Machine) Apply(step provider.LoginStep, err error, now time.Time) Answer {
	if m.state == StateClosed || m.state == StateReady || m.state == StateConnectedPIN {
		return m.Answer() // a late answer after the sign-in ended or connected
	}
	answered := m.answered
	m.answered = ""
	if err != nil {
		m.applyError(err)
		return m.Answer()
	}
	wrong := answered != "" && step.Kind == answered &&
		(answered == provider.StepPassword || answered == provider.StepCode || answered == provider.StepCaptcha)
	switch {
	case wrong && step.Kind == provider.StepPassword:
		m.err = CodeWrongPassword
	case wrong && step.Kind == provider.StepCaptcha:
		m.err = CodeWrongCaptcha
	case wrong:
		m.err = CodeWrongCode
	default:
		m.err = ""
	}
	m.methods, m.anotherWay, m.captcha = nil, false, provider.Captcha{}
	switch step.Kind {
	case provider.StepPassword:
		m.state = StateWaitingPassword
	case provider.StepChoose:
		for _, method := range provider.SupportedMethods {
			for _, o := range step.Methods {
				if o == method {
					m.methods = append(m.methods, method)
					break
				}
			}
		}
		if len(m.methods) == 0 {
			m.close(CodeMethodUnsupported)
			return m.Answer()
		}
		m.state = StateWaitingChoice
	case provider.StepCode:
		m.state = StateWaitingCode
		m.codeKind = codeKind(step.CodeKind)
		m.anotherWay = step.CanCancel
	case provider.StepCaptcha:
		m.state, m.captcha = StateWaitingCaptcha, step.Captcha
	case provider.StepApproval:
		m.state = StateWaitingApproval
		m.anotherWay = step.CanCancel
		m.approvalSince = now
	case provider.StepDone:
		if step.Account.ID == "" {
			m.close(CodeOther)
			return m.Answer()
		}
		account := step.Account
		m.account = &account
		m.finishing = true
		m.state = StateStarting
	default:
		m.close(CodeOther)
	}
	return m.Answer()
}

func codeKind(k provider.CodeKind) provider.CodeKind {
	switch k {
	case provider.CodeApp, provider.CodeSMS, provider.CodeWhatsApp, provider.CodeBackup:
		return k
	}
	return provider.CodeOther
}

func unreachable(err error) bool {
	return errors.Is(err, provider.ErrUnreachable) || errors.Is(err, context.DeadlineExceeded)
}

func (m *Machine) applyError(err error) {
	if unreachable(err) {
		m.err = CodeUnreachable
		return
	}
	code, ok := provider.LoginErrorCodeOf(err)
	if !ok {
		m.close(CodeOther)
		return
	}
	switch code {
	case provider.ErrCodeAFADStopped:
		m.close(CodeNotApproved)
	case provider.ErrCodeReCaptcha, provider.ErrCodeTextCaptcha, provider.ErrCodeSilentCaptcha:
		m.close(CodeCheckUnsupported)
	case provider.ErrCodeCheckpoint, provider.ErrCodeChallenge, provider.ErrCodeConsent,
		provider.ErrCodePasswordResetRequired, provider.ErrCodeAccountRecovery:
		var refused *provider.LoginError
		if errors.As(err, &refused) && refused.Step != "" {
			m.close(CodeCheckUnsupported) // a step of this sign-in: facebook.com shows her nothing of it
			return
		}
		m.close(CodeCheckNeeded)
	case provider.ErrCodeMandatoryOAuth, provider.ErrCodeMandatoryPasskey,
		provider.ErrCodeNoSupportedMFA, provider.ErrCodeNoSMSAvailable:
		m.close(CodeMethodUnsupported)
	case provider.ErrCodePhoneNumber:
		m.state, m.err = StateWaitingPassword, CodePhoneNumber
	case provider.ErrCodeInvalidUsername:
		m.state, m.err = StateWaitingPassword, CodeWrongUsername
	case provider.ErrCodeRateLimited:
		m.close(CodeRateLimited)
	case provider.ErrCodeAccountSuspended:
		m.close(CodeBlocked)
	case provider.ErrCodeClientHTTPFailed:
		m.err = CodeUnreachable
	default:
		m.close(CodeOther)
	}
}

// Connected is called once messagix said done and the session is committed
// to its vault, its inbox loaded and E2EE connected. backupErr is
// History.HasBackup's answer: nil asks for the PIN (connected_pin); any
// error, ErrNoPINBackup included, is ready with no PIN step.
func (m *Machine) Connected(backupErr error, now time.Time) Answer {
	if !m.finishing || m.state != StateStarting {
		return m.Answer()
	}
	m.finishing, m.err, m.lastStepAt = false, "", now
	if backupErr == nil {
		m.state = StateConnectedPIN
	} else {
		m.state = StateReady
	}
	return m.Answer()
}

// ApplyPIN feeds the outcome of SubmitPIN. On Accepted the session has
// already enrolled and committed the history device.
func (m *Machine) ApplyPIN(res provider.PINResult, err error, now time.Time) Answer {
	if m.state != StateConnectedPIN {
		return m.Answer()
	}
	if err != nil {
		if code, ok := provider.LoginErrorCodeOf(err); ok && code == provider.ErrCodeHistoryPINLimit {
			m.stopPIN()
			return m.Answer()
		}
		m.err = CodeUnreachable // still connected; the PIN step stays
		return m.Answer()
	}
	if res.Accepted {
		m.state, m.err, m.pinTries = StateReady, "", 0
		return m.Answer()
	}
	// Meta counts the tries: the step ends only when its count is 0 or missing.
	if res.TriesLeft <= 0 {
		m.stopPIN()
		return m.Answer()
	}
	m.err, m.pinTries = CodeWrongPIN, res.TriesLeft
	return m.Answer()
}

func (m *Machine) stopPIN() {
	m.state, m.err, m.pinTries = StateReady, CodePINStopped, 0
}

// Tick ends a sign-in that waited too long: an approval wait after 10
// minutes, any other pending step 10 minutes after the last one, both with
// expired. A PIN step left open counts as Skip: the account stays connected.
func (m *Machine) Tick(now time.Time) Answer {
	switch m.state {
	case StateClosed, StateReady:
	case StateWaitingBrowser:
		if !now.Before(m.lastStepAt.Add(BrowserTTL)) {
			m.close(CodeExpired)
		}
	case StateWaitingApproval:
		if !now.Before(m.approvalSince.Add(ApprovalTTL)) {
			m.close(CodeExpired)
		}
	case StateConnectedPIN:
		if !now.Before(m.lastStepAt.Add(PendingTTL)) {
			m.state, m.err, m.pinTries = StateReady, "", 0
		}
	default:
		if !now.Before(m.lastStepAt.Add(PendingTTL)) {
			m.close(CodeExpired)
		}
	}
	return m.Answer()
}

// Close ends the sign-in with code, for endings the session decides: the
// sheet's X (other), or a commit that failed three times (other). The
// account is already connected at the PIN step, so closing that step is
// Skip, and a ready sign-in stays ready.
func (m *Machine) Close(code Code) Answer {
	switch m.state {
	case StateReady:
	case StateConnectedPIN:
		m.state, m.err, m.pinTries = StateReady, "", 0
	default:
		m.close(code)
	}
	return m.Answer()
}

func (m *Machine) close(code Code) {
	m.state, m.err = StateClosed, code
	m.finishing, m.methods, m.anotherWay, m.pinTries = false, nil, false, 0
	m.account = nil
}
