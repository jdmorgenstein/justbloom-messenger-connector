// Package fake is the scripted fake of provider.Provider (T120 edge cases
// section 13). It plays login steps and errors from a script (edge cases
// 7.3), thread types, message kinds, deletes, edits, timers, view-once items,
// history pages with PIN results, and send answers, and it records every call
// so tests can assert what reached "Meta": the sign-out, and zero
// read-receipt, typing or presence calls. Its clock is injectable.
package fake

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

var (
	_ provider.Provider = (*Fake)(nil)
	_ provider.History  = (*SecureHistory)(nil)
)

// ---------------------------------------------------------------- clock

// DefaultStart is the fake clock's start when none is given.
var DefaultStart = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// Clock is a controllable clock: time moves only on Advance.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts a clock at start.
func NewClock(start time.Time) *Clock { return &Clock{t: start} }

// Now is the clock's current time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock on by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// ---------------------------------------------------------------- calls

// Method names as recorded in Call.Method.
const (
	CallLogin       = "Login"
	CallCancelLogin = "CancelLogin"
	CallConnect     = "Connect"
	CallSend        = "Send"
	CallDownload    = "Download"
	CallHasBackup   = "HasBackup"
	CallSubmitPIN   = "SubmitPIN"
	CallThreads     = "Threads"
	CallFetchPage   = "FetchPage"
	CallLogout      = "Logout"
)

// ForbiddenMethods are the calls owner decision 4 rules out. provider.Provider
// has none of them, so ForbiddenCalls is always empty unless a later change
// adds one to the interface and the fake.
var ForbiddenMethods = []string{"MarkRead", "SendReceipt", "SetTyping", "SendTyping", "SetPresence", "SendPresence", "SetActive"}

// Call is one recorded call. Detail never holds a secret: it is the input
// kind, a peer id, a thread id or a media id.
type Call struct {
	Method string
	At     time.Time
	Wall   time.Time // the real time, for what is spaced in real time
	Detail string
}

// ---------------------------------------------------------------- scripts

// LoginReply is one scripted answer to Login.
type LoginReply struct {
	Step provider.LoginStep
	Err  error
	// Await blocks the call until Approve (answers Step/Err), Deny
	// (answers ErrCodeAFADStopped), CancelLogin or ctx ends.
	Await bool
}

// PasswordStep scripts the username-and-password step.
func PasswordStep() LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepPassword}}
}

// ChooseStep scripts a method choice.
func ChooseStep(methods ...provider.Method) LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepChoose, Methods: methods}}
}

// CodeStep scripts a security-code step.
func CodeStep(kind provider.CodeKind, anotherWay bool) LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepCode, CodeKind: kind, CanCancel: anotherWay}}
}

// CaptchaStep scripts Meta's text captcha.
func CaptchaStep(image, audio string) LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepCaptcha, Captcha: provider.Captcha{Image: image, Audio: audio}}}
}

// ApprovalStep scripts the approve-on-another-device step.
func ApprovalStep(canCancel bool) LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepApproval, CanCancel: canCancel}}
}

// Done scripts a finished sign-in.
func Done(id, name string) LoginReply {
	return LoginReply{Step: provider.LoginStep{Kind: provider.StepDone, Account: provider.Account{ID: id, Name: name}}}
}

// Fails scripts a messagix login error.
func Fails(code provider.LoginErrorCode) LoginReply {
	return LoginReply{Err: &provider.LoginError{Code: code}}
}

// FailsWith scripts any error, for example provider.ErrUnreachable.
func FailsWith(err error) LoginReply { return LoginReply{Err: err} }

// Awaiting makes a reply wait for Approve or Deny first.
func Awaiting(then LoginReply) LoginReply {
	then.Await = true
	return then
}

// SendReply is one scripted answer to Send.
type SendReply struct {
	Result provider.SendResult
	Err    error
	Hang   bool // never answers; the call returns when ctx ends
}

// PINReply is one scripted answer to SubmitPIN.
type PINReply struct {
	Result provider.PINResult
	Err    error
}

// RightPIN, WrongPIN and PINLimit script SubmitPIN.
func RightPIN() PINReply { return PINReply{Result: provider.PINResult{Accepted: true}} }

// WrongPIN answers a wrong PIN with Meta's tries left.
func WrongPIN(triesLeft int) PINReply {
	return PINReply{Result: provider.PINResult{TriesLeft: triesLeft}}
}

// PINLimit answers HistoryPINLimit.
func PINLimit() PINReply {
	return PINReply{Err: &provider.LoginError{Code: provider.ErrCodeHistoryPINLimit}}
}

// Media is a scripted attachment.
type Media struct {
	Data []byte
	MIME string
	Err  error
}

// Sent is one text handed to Send.
type Sent struct {
	PeerID string
	Text   string
}

// EventBuffer is the capacity of the fake's event channel.
const EventBuffer = 1024

// VoiceBytes is a fake Ogg voice message of n bytes (at least the header).
func VoiceBytes(n int) []byte {
	b := []byte("OggS")
	for len(b) < n {
		b = append(b, 1)
	}
	return b
}

// ---------------------------------------------------------------- fake

// Fake is a scripted provider.Provider. It is safe for concurrent use.
type Fake struct {
	clock *Clock

	mu            sync.Mutex
	archiveUnread bool // ArchiveUnread's answer
	calls         []Call
	inputs        []provider.LoginInput
	login         []LoginReply
	connect       []error
	sends         []SendReply
	sent          []Sent
	nextID        int
	media         map[string]Media
	logoutOK      bool
	logoutErr     error
	loggedOut     bool
	history       *SecureHistory
	decide        chan bool
	cancel        chan struct{}
	events        chan provider.Event
	pins          []string
	pinReplies    []PINReply
	cursors       map[string]time.Time
	waiting       provider.Waiting
	dropped       int // held requests a limit dropped, not told yet (meta's s:reqDropped)
}

// DropRequests adds n held requests that went by a limit.
func (f *Fake) DropRequests(n int) { f.mu.Lock(); f.dropped += n; f.mu.Unlock() }

// RequestsDropped is how many held requests went by a limit and were not told yet.
func (f *Fake) RequestsDropped() int { f.mu.Lock(); defer f.mu.Unlock(); return f.dropped }

// RequestsLanded takes n off the count once a heartbeat that carried it landed.
func (f *Fake) RequestsLanded(_ context.Context, n int) bool {
	f.mu.Lock()
	f.dropped = max(f.dropped-n, 0)
	f.mu.Unlock()
	return true
}

// New makes a fake on clock (a new clock at DefaultStart when nil). By
// default the account has no PIN backup, Logout is confirmed, Connect
// succeeds and every Send succeeds with a final id.
func New(clock *Clock) *Fake {
	if clock == nil {
		clock = NewClock(DefaultStart)
	}
	f := &Fake{
		clock:    clock,
		media:    map[string]Media{},
		logoutOK: true,
		decide:   make(chan bool, 1),
		cancel:   make(chan struct{}, 1),
		events:   make(chan provider.Event, EventBuffer),
	}
	f.history = &SecureHistory{f: f, backup: provider.ErrNoPINBackup, pages: map[string][]provider.HistoryPage{}}
	return f
}

// Clock is the fake's clock.
func (f *Fake) Clock() *Clock { return f.clock }

// record appends a call; the caller holds f.mu.
func (f *Fake) record(method, detail string) {
	f.calls = append(f.calls, Call{Method: method, At: f.clock.Now(), Wall: time.Now(), Detail: detail})
}

// ScriptLogin appends answers for the next Login calls. When the script runs
// out, Login answers ErrCodeUninformative.
func (f *Fake) ScriptLogin(replies ...LoginReply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.login = append(f.login, replies...)
}

// Approve lets an Awaiting reply answer.
func (f *Fake) Approve() {
	select {
	case f.decide <- true:
	default:
	}
}

// Deny makes an Awaiting reply answer AFADStopped.
func (f *Fake) Deny() {
	select {
	case f.decide <- false:
	default:
	}
}

// Login plays the next scripted reply.
func (f *Fake) Login(ctx context.Context, input provider.LoginInput) (provider.LoginStep, error) {
	f.mu.Lock()
	f.record(CallLogin, string(input.Kind))
	f.inputs = append(f.inputs, input)
	if len(f.login) == 0 {
		f.mu.Unlock()
		return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeUninformative}
	}
	r := f.login[0]
	f.login = f.login[1:]
	f.mu.Unlock()
	if r.Await {
		select {
		case ok := <-f.decide:
			if !ok {
				return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeAFADStopped}
			}
		case <-f.cancel:
			return provider.LoginStep{}, provider.ErrLoginCancelled
		case <-ctx.Done():
			return provider.LoginStep{}, ctx.Err()
		}
	}
	return r.Step, r.Err
}

// CancelLogin records the cancel and wakes a waiting approval.
func (f *Fake) CancelLogin(ctx context.Context) error {
	f.mu.Lock()
	f.record(CallCancelLogin, "")
	f.mu.Unlock()
	select {
	case f.cancel <- struct{}{}:
	default:
	}
	return nil
}

// ScriptConnect appends answers for the next Connect calls (nil succeeds).
func (f *Fake) ScriptConnect(errs ...error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connect = append(f.connect, errs...)
}

// Connect plays the next scripted answer, or succeeds.
func (f *Fake) Connect(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(CallConnect, "")
	if len(f.connect) == 0 {
		return nil
	}
	err := f.connect[0]
	f.connect = f.connect[1:]
	return err
}

// Resume records the cursors a restore hands over, and each that moved since (as the real one, it adds to them).
func (f *Fake) Resume(cursors map[string]time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("Resume", fmt.Sprint(len(cursors)))
	if f.cursors == nil {
		f.cursors = map[string]time.Time{}
	}
	for k, v := range cursors {
		f.cursors[k] = v
	}
}

// LiveStart records the live start the service told.
func (f *Fake) LiveStart(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("LiveStart", fmt.Sprint(t.UnixMilli()))
}

// SetArchiveUnread sets what ArchiveUnread answers.
func (f *Fake) SetArchiveUnread(unread bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.archiveUnread = unread
}

// ArchiveUnread answers as meta's does: whether the archive is not yet read back to the live start.
func (f *Fake) ArchiveUnread() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.archiveUnread
}

// HistoryStart records the history start the service told.
func (f *Fake) HistoryStart(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("HistoryStart", fmt.Sprint(t.UnixMilli()))
}

// Cursors is what Resume was last given.
func (f *Fake) Cursors() map[string]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cursors
}

// Close records a disconnect that keeps the sign-in.
func (f *Fake) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("Close", "")
}

// SetWaiting sets what Waiting answers.
func (f *Fake) SetWaiting(w provider.Waiting) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waiting = w
}

// Waiting implements provider.Provider.
func (f *Fake) Waiting() provider.Waiting {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waiting
}

// Events is the stream the Push methods write to.
func (f *Fake) Events() <-chan provider.Event { return f.events }

// ScriptSend appends answers for the next Send calls.
func (f *Fake) ScriptSend(replies ...SendReply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, replies...)
}

// Send plays the next scripted answer, or succeeds with a new final id.
func (f *Fake) Send(ctx context.Context, peerID, text string) (provider.SendResult, error) {
	f.mu.Lock()
	f.record(CallSend, peerID)
	f.sent = append(f.sent, Sent{PeerID: peerID, Text: text})
	f.nextID++
	id := f.nextID
	scripted := len(f.sends) > 0
	var r SendReply
	if scripted {
		r = f.sends[0]
		f.sends = f.sends[1:]
	}
	f.mu.Unlock()
	if !scripted {
		return provider.SendResult{ThreadID: "thread." + peerID, MessageID: fmt.Sprintf("mid.fake%d", id), Final: true}, nil
	}
	if r.Hang {
		<-ctx.Done()
		return provider.SendResult{}, ctx.Err()
	}
	return r.Result, r.Err
}

// AddMedia makes an attachment downloadable.
func (f *Fake) AddMedia(id string, data []byte, mime string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.media[id] = Media{Data: append([]byte(nil), data...), MIME: mime}
}

// FailMedia makes an attachment's download fail with err.
func (f *Fake) FailMedia(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.media[id] = Media{Err: err}
}

// Download answers an added attachment, or ErrMediaUnavailable.
func (f *Fake) Download(ctx context.Context, ref provider.MediaRef) ([]byte, string, error) {
	f.mu.Lock()
	f.record(CallDownload, ref.ID)
	m, ok := f.media[ref.ID]
	f.mu.Unlock()
	if !ok {
		return nil, "", provider.ErrMediaUnavailable
	}
	if m.Err != nil {
		return nil, "", m.Err
	}
	return append([]byte(nil), m.Data...), m.MIME, nil
}

// History is the fake secure-history client.
func (f *Fake) History() provider.History { return f.history }

// Secure is the fake secure-history client, for scripting it.
func (f *Fake) Secure() *SecureHistory { return f.history }

// SetLogout sets Logout's answer.
func (f *Fake) SetLogout(confirmed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logoutOK, f.logoutErr = confirmed, err
}

// Logout records the sign-out and answers as set.
func (f *Fake) Logout(ctx context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(CallLogout, "")
	if f.logoutErr != nil {
		return false, f.logoutErr
	}
	f.loggedOut = f.logoutOK
	return f.logoutOK, nil
}

// LoggedOut reports whether a confirmed sign-out happened.
func (f *Fake) LoggedOut() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loggedOut
}

// ---------------------------------------------------------------- events

// Push sends one event to the stream.
func (f *Fake) Push(ev provider.Event) { f.events <- ev }

// PushThread plays thread info.
func (f *Fake) PushThread(t provider.Thread) {
	f.Push(provider.Event{Kind: provider.EventThread, Thread: &t})
}

// PushMessage plays a live message.
func (f *Fake) PushMessage(m provider.Message) {
	f.Push(provider.Event{Kind: provider.EventMessage, Message: &m})
}

// PushEdit plays an edit.
func (f *Fake) PushEdit(e provider.Edit) {
	f.Push(provider.Event{Kind: provider.EventEdit, Edit: &e})
}

// PushUnsend plays an unsend for everyone.
func (f *Fake) PushUnsend(u provider.Unsend) {
	f.Push(provider.Event{Kind: provider.EventUnsend, Unsend: &u})
}

// PushNotice plays a reaction, receipt, typing or admin notice.
func (f *Fake) PushNotice(threadID string, kind provider.ContentKind) {
	f.Push(provider.Event{Kind: provider.EventNotice, Notice: &provider.Notice{ThreadID: threadID, Kind: kind}})
}

// PushPage plays history Meta pushes at connect.
func (f *Fake) PushPage(p provider.HistoryPage) {
	f.Push(provider.Event{Kind: provider.EventHistoryPage, Page: &p})
}

// PushSent plays a Lightspeed send's final id.
func (f *Fake) PushSent(threadID, pendingID, finalID string) {
	f.Push(provider.Event{Kind: provider.EventSent, Send: &provider.SendUpdate{ThreadID: threadID, PendingID: pendingID, FinalID: finalID}})
}

// PushSendFailed plays a failed send.
func (f *Fake) PushSendFailed(threadID, pendingID, code string) {
	f.Push(provider.Event{Kind: provider.EventSendFailed, Send: &provider.SendUpdate{ThreadID: threadID, PendingID: pendingID, Code: code}})
}

// PushStop plays a session that needs a person.
func (f *Fake) PushStop(reason provider.StopReason) {
	f.Push(provider.Event{Kind: provider.EventStopped, Stop: reason})
}

// ---------------------------------------------------------------- fixtures

// DirectThread is a one-to-one inbox thread with a person.
func DirectThread(id, peerID, name string) provider.Thread {
	return provider.Thread{ID: id, Type: provider.ThreadOneToOne, Folder: provider.FolderInbox, PeerID: peerID, PeerKind: provider.PeerPerson, PeerName: name}
}

// MessageIn is a message in thread t at the clock's time.
func (f *Fake) MessageIn(t provider.Thread, id string, content provider.Content) provider.Message {
	return provider.Message{ThreadID: t.ID, ID: id, SentAt: f.clock.Now(), Content: content}
}

// Text is text content.
func Text(s string) provider.Content { return provider.Content{Kind: provider.ContentText, Text: s} }

// Voice is voice content for an attachment id.
func Voice(mediaID string, size int64, mime string) provider.Content {
	return provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: mediaID, Size: size, MIME: mime}}
}

// ---------------------------------------------------------------- record

// Calls is a copy of every recorded call.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.calls...)
}

// CallCount counts recorded calls of one method.
func (f *Fake) CallCount(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.Method == method {
			n++
		}
	}
	return n
}

// ForbiddenCalls are the recorded read-receipt, typing or presence calls.
func (f *Fake) ForbiddenCalls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Call
	for _, c := range f.calls {
		for _, m := range ForbiddenMethods {
			if c.Method == m {
				out = append(out, c)
			}
		}
	}
	return out
}

// Inputs is a copy of every Login input, secrets included (tests only).
func (f *Fake) Inputs() []provider.LoginInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]provider.LoginInput(nil), f.inputs...)
}

// SentTexts is a copy of every text handed to Send.
func (f *Fake) SentTexts() []Sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Sent(nil), f.sent...)
}

// SubmittedPINs is a copy of every PIN handed to SubmitPIN (tests only).
func (f *Fake) SubmittedPINs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.pins...)
}

// ---------------------------------------------------------------- history

// SecureHistory is the fake secure-history client. It shares the Fake's lock
// and call log.
type SecureHistory struct {
	f       *Fake
	backup  error
	threads []provider.Thread
	pages   map[string][]provider.HistoryPage
	listErr []error // the next Threads calls fail with these, in order
	pageErr []error // the next FetchPage calls fail with these, in order
}

// FailThreads makes the next Threads calls fail with errs, in order.
func (h *SecureHistory) FailThreads(errs ...error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.listErr = append(h.listErr, errs...)
}

// FailPages makes the next FetchPage calls fail with errs, in order.
func (h *SecureHistory) FailPages(errs ...error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.pageErr = append(h.pageErr, errs...)
}

// SetBackup says whether the account has a PIN backup.
func (h *SecureHistory) SetBackup(has bool) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	if has {
		h.backup = nil
	} else {
		h.backup = provider.ErrNoPINBackup
	}
}

// SetBackupError makes HasBackup fail with err.
func (h *SecureHistory) SetBackupError(err error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.backup = err
}

// ScriptPIN appends answers for the next SubmitPIN calls. When the script
// runs out, SubmitPIN answers a wrong PIN with 10 tries left.
func (h *SecureHistory) ScriptPIN(replies ...PINReply) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.pinReplies = append(h.f.pinReplies, replies...)
}

// AddThread adds a thread with its pages, newest page first.
func (h *SecureHistory) AddThread(t provider.Thread, pages ...provider.HistoryPage) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.threads = append(h.threads, t)
	for i := range pages {
		pages[i].ThreadID = t.ID
	}
	h.pages[t.ID] = append(h.pages[t.ID], pages...)
}

// HasBackup answers as set.
func (h *SecureHistory) HasBackup(ctx context.Context) error {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.record(CallHasBackup, "")
	return h.backup
}

// SubmitPIN plays the next scripted answer.
func (h *SecureHistory) SubmitPIN(ctx context.Context, pin string) (provider.PINResult, error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.record(CallSubmitPIN, "")
	h.f.pins = append(h.f.pins, pin)
	if len(h.f.pinReplies) == 0 {
		return provider.PINResult{TriesLeft: 10}, nil
	}
	r := h.f.pinReplies[0]
	h.f.pinReplies = h.f.pinReplies[1:]
	return r.Result, r.Err
}

// Threads lists the added threads.
func (h *SecureHistory) Threads(ctx context.Context) ([]provider.Thread, error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.record(CallThreads, "")
	if len(h.listErr) > 0 {
		err := h.listErr[0]
		h.listErr = h.listErr[1:]
		return nil, err
	}
	return append([]provider.Thread(nil), h.threads...), nil
}

// FetchPage answers the thread's next page in order, at most req.Count
// messages; when none is left it answers an empty page with Done set.
func (h *SecureHistory) FetchPage(ctx context.Context, req provider.PageRequest) (provider.HistoryPage, error) {
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	h.f.record(CallFetchPage, req.ThreadID)
	if len(h.pageErr) > 0 {
		err := h.pageErr[0]
		h.pageErr = h.pageErr[1:]
		return provider.HistoryPage{}, err
	}
	queue := h.pages[req.ThreadID]
	if len(queue) == 0 {
		return provider.HistoryPage{ThreadID: req.ThreadID, Done: true}, nil
	}
	p := queue[0]
	h.pages[req.ThreadID] = queue[1:]
	limit := req.Count
	if limit <= 0 || limit > provider.MaxPageSize {
		limit = provider.MaxPageSize
	}
	if len(p.Messages) > limit {
		p.Messages = p.Messages[:limit]
	}
	p.Messages = append([]provider.Message(nil), p.Messages...)
	if len(h.pages[req.ThreadID]) == 0 {
		p.Done = true
	}
	return p, nil
}

// StartWeb takes a remote-browser handoff (T368): the next scripted login reply answers it. Only the cookie
// names are recorded, sorted, never their values.
func (f *Fake) StartWeb(ctx context.Context, cookies map[string]string) (provider.Account, error) {
	names := make([]string, 0, len(cookies))
	for k := range cookies {
		names = append(names, k)
	}
	sort.Strings(names)
	f.mu.Lock()
	f.record("StartWeb", strings.Join(names, ","))
	if len(f.login) == 0 {
		f.mu.Unlock()
		return provider.Account{}, &provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}
	}
	r := f.login[0]
	f.login = f.login[1:]
	f.mu.Unlock()
	return r.Step.Account, r.Err
}
