// Package logx is the connector's only log (T120 criterion 3, edge cases
// section 4). Every line is one allowlisted event code, optionally with one
// allowlisted reason code; nothing else can be written. There is no way to
// pass a field, a message, an id, a name, a username, a password, a code, a
// PIN, a cookie or a token: the API takes codes only, and a code that is not
// on the list is written as "other".
//
// Library returns a writer for messagix's and whatsmeow's zerolog logger
// (level warn): it keeps only the line's level and drops every field.
package logx

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
)

const prefix = "messenger_"

// events is the event-code allowlist.
var events = map[string]bool{
	"started":           true,
	"session_opened":    true,
	"session_restored":  true,
	"session_closed":    true,
	"signin_step":       true,
	"signin_closed":     true,
	"signin_refused":    true,
	"ready":             true,
	"needs_person":      true,
	"commit":            true,
	"commit_failed":     true,
	"restore_failed":    true,
	"reconnect":         true,
	"delivery_refused":  true,
	"delivery_retry":    true,
	"history_page":      true,
	"history_wait":      true,
	"pin_step":          true,
	"voice_unavailable": true,
	"voice_refused":     true,
	"send":              true,
	"send_unknown":      true,
	"sign_out":          true,
	"library_log":       true,
	"shutdown":          true,
	"error":             true,
	"set_aside":         true,
	"set_aside_full":    true,
	"redelivered":       true,
	"intake_full":       true,
	"lost":              true,
}

// reasons is the reason-code allowlist: the sign-in codes of edge cases 7.3
// and 8.2, step names, stop reasons and delivery answers.
var reasons = map[string]bool{
	"wrong_password": true, "wrong_code": true, "wrong_username": true, "phone_number": true,
	"not_approved": true, "check_needed": true, "check_unsupported": true, "method_unsupported": true,
	"rate_limited": true, "blocked": true, "other": true, "unreachable": true,
	"expired": true, "wrong_pin": true, "pin_stopped": true,
	"wrong_step": true, "invalid": true,
	"password": true, "choose": true, "code": true, "captcha": true, "another_way": true, "pin": true, "skip_pin": true,
	"signed_out": true, "authority_changed": true, "channel_off": true, "not_found": true,
	"timeout": true, "confirmed": true, "not_confirmed": true,
}

// refusals are messagix's login error codes (provider.LoginErrorCode) and the
// names of its steps the connector cannot finish.
var refusals = map[string]bool{
	"MissingCookies": true, "Challenge": true, "Consent": true, "Checkpoint": true, "TokenInvalidated": true,
	"PhoneNumber": true, "InvalidUsername": true, "AFADStopped": true, "MandatoryOAuth": true, "NoSupportedMFA": true,
	"ReCaptcha": true, "NoSMSAvailable": true, "MandatoryPasskey": true, "TokenExchange": true, "RateLimited": true,
	"AccountSuspended": true, "HistoryPINLimit": true, "InboxLoadFailed": true, "ClientHTTPFailed": true,
	"PasswordResetRequired": true, "AccountRecovery": true, "Uninformative": true, "TextCaptcha": true,
	"SilentCaptcha": true, "Unknown": true,
	"dialog": true, "confirmation_action": true, "account_selection": true, "choose_contact_point": true,
	"connect": true, // the first connection, right after the sign-in
}

// levels is the zerolog level allowlist.
var levels = map[string]bool{
	"trace": true, "debug": true, "info": true, "warn": true, "error": true, "fatal": true, "panic": true,
}

// Logger writes allowlisted lines to one writer. It is safe for concurrent use.
type Logger struct {
	mu sync.Mutex
	w  io.Writer
}

// New logs to w (io.Discard when nil). Production passes os.Stdout.
func New(w io.Writer) *Logger {
	if w == nil {
		w = io.Discard
	}
	return &Logger{w: w}
}

type line struct {
	Event  string `json:"event"`
	Reason string `json:"reason,omitempty"`
	Level  string `json:"level,omitempty"`
	Step   string `json:"step,omitempty"`
}

// Event writes {"event":"messenger_<code>"}.
func (l *Logger) Event(code string) {
	l.write(line{Event: eventName(code)})
}

// Reason writes {"event":"messenger_<code>","reason":"<reason>"}; a reason
// not on the list is written as "other".
func (l *Logger) Reason(code, reason string) {
	ln := line{Event: eventName(code), Reason: "other"}
	if reasons[reason] {
		ln.Reason = reason
	}
	l.write(ln)
}

// Refusal writes {"event":"messenger_signin_refused","reason":"<code>","step":"<step>"}:
// which answer of Meta's ended or sent back a sign-in. What is not on the list is written as "other".
func (l *Logger) Refusal(code, step string) {
	ln := line{Event: eventName("signin_refused"), Reason: "other"}
	if refusals[code] {
		ln.Reason = code
	}
	if step != "" {
		ln.Step = "other"
		if refusals[step] {
			ln.Step = step
		}
	}
	l.write(ln)
}

// lost are the fixed beginnings of the library lines that say a message was
// taken from Meta (and acknowledged, or about to be) with nothing handed to the
// connector: messagix v0.2611.0 and the pinned whatsmeow. They are only ever
// compared; the rest of the line is never looked at or kept.
var lost = []string{
	"Failed to parse table",                                      // messagix socket.go: the frame is acknowledged
	"Encountered unknown unsupported frame, dropping",            // messagix dgw/socket.go
	"Failed to unmarshal DGW frame, dropping",                    // messagix dgw/socket.go
	"Unexpected non-binary DGW message, dropping",                // messagix dgw/socket.go
	"Received data frame for unknown stream",                     // messagix dgw/socket.go: acknowledged
	"Failed to parse message: ",                                  // whatsmeow message.go: NackParsingError
	"Unhandled encrypted message (type ",                         // whatsmeow message.go
	"Unknown version ",                                           // whatsmeow message.go: receipt sent
	"Message decryption for ",                                    // whatsmeow message.go: a panic, acknowledged
	"Event handler panicked while handling a *events.FBMessage",  // whatsmeow client.go: acknowledged
	"Event handler panicked while handling a *events.Undecrypta", // whatsmeow client.go: acknowledged
}

// Library is the writer for messagix's and whatsmeow's zerolog logger. Each
// line becomes {"event":"messenger_library_log","level":"<level>"}. onLost, when
// set, is called for a line that says a message was dropped.
func (l *Logger) Library(onLost ...func()) io.Writer { return libraryWriter{l: l, onLost: onLost} }

type libraryWriter struct {
	l      *Logger
	onLost []func()
}

func (w libraryWriter) Write(p []byte) (int, error) {
	var probe struct {
		Level   string `json:"level"`
		Message string `json:"message"`
	}
	level := "other"
	if json.Unmarshal(p, &probe) == nil && levels[probe.Level] {
		level = probe.Level
	}
	for _, start := range lost {
		if strings.HasPrefix(probe.Message, start) {
			for _, f := range w.onLost {
				f()
			}
		}
	}
	w.l.write(line{Event: prefix + "library_log", Level: level})
	return len(p), nil
}

func eventName(code string) string {
	if events[code] {
		return prefix + code
	}
	return prefix + "other"
}

func (l *Logger) write(ln line) {
	b, err := json.Marshal(ln)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(b)
}
