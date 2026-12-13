// Package provider is the connector's own interface over messagix (sign-in,
// the Lightspeed socket, secure history) and whatsmeow (encrypted chats).
//
// The real adapter implements it once mautrix-meta v0.2611.0 is
// pinned (on or after 2026-11-30, T120 edge cases section 4). Until then
// internal/fake implements it for every test. Nothing in this package names a
// messagix or whatsmeow type, so the rest of the connector compiles and is
// tested with the standard library only.
//
// There is deliberately no read-receipt, typing or presence method (owner
// decision 4): the only thing this interface can send to Meta on the
// advocate's behalf is a text she wrote (Send).
package provider

import (
	"context"
	"errors"
	"time"
)

// Provider is one Messenger session: one Facebook account, its Lightspeed
// socket and its encrypted-chat device.
type Provider interface {
	// Login runs one sign-in step (messagix MessengerLite.DoLoginSteps). The
	// first call has Kind InputStart. A StepApproval answer is followed by a
	// call with Kind InputWait, which blocks until the sign-in is approved,
	// denied (ErrCodeAFADStopped), cancelled (ErrLoginCancelled) or ctx ends.
	Login(ctx context.Context, input LoginInput) (LoginStep, error)
	// CancelLogin abandons a pending sign-in (messagix CancelLoginStep).
	CancelLogin(ctx context.Context) error
	// Connect opens the Lightspeed socket and the encrypted-chat client.
	Connect(ctx context.Context) error
	// Events is the session's event stream; it is never closed while the
	// provider lives.
	Events() <-chan Event
	// Send sends one text to the person: to the encrypted thread when there
	// is one, else to the Lightspeed thread (edge cases 9.5).
	Send(ctx context.Context, peerID, text string) (SendResult, error)
	// Download fetches a voice message's bytes and its MIME type.
	Download(ctx context.Context, ref MediaRef) (data []byte, mime string, err error)
	// History is the encrypted history backup (messagix securehistory).
	History() History
	// Logout signs the device out of Facebook. confirmed is false when
	// Facebook did not confirm it (MS69).
	Logout(ctx context.Context) (confirmed bool, err error)
	// Resume tells the provider, before Connect, the time of the last message
	// the backend accepted in each thread: newer ones Meta pushes at connect
	// are missed live messages, the rest is history.
	Resume(cursors map[string]time.Time)
	// Close drops the connections and keeps the sign-in.
	Close()
	// Waiting is what the provider took from Meta, committed to the vault, and
	// could not hand over yet because the message's chat is not known.
	Waiting() Waiting
}

// Waiting counts what waits in the vault for its chat (T65 C2 and C6).
type Waiting struct {
	Count int
	Since time.Time // when the oldest was taken
	Full  bool      // at its bound: nothing more is taken, or acknowledged, until it shrinks
}

// History is the PIN-protected encrypted chat backup.
type History interface {
	// HasBackup answers nil when the account has a PIN backup, and an error
	// matching ErrNoPINBackup when it has none.
	HasBackup(ctx context.Context) error
	// SubmitPIN tries the six-digit PIN once. A wrong PIN is not an error: it
	// answers Accepted false with Meta's tries left. Exhausting Meta's tries
	// is a *LoginError with ErrCodeHistoryPINLimit.
	SubmitPIN(ctx context.Context, pin string) (PINResult, error)
	// Threads lists the threads the backup holds.
	Threads(ctx context.Context) ([]Thread, error)
	// FetchPage reads one page of a thread, newest first, at most
	// MaxPageSize messages.
	FetchPage(ctx context.Context, req PageRequest) (HistoryPage, error)
}

// MaxPageSize is the largest history page the connector asks for.
const MaxPageSize = 100

// Sentinel errors.
var (
	// ErrNoPINBackup: the account has no encrypted backup (securehistory).
	ErrNoPINBackup = errors.New("provider: no PIN backup")
	// ErrLoginCancelled: the pending sign-in was cancelled.
	ErrLoginCancelled = errors.New("provider: login cancelled")
	// ErrUnreachable: Meta could not be reached; nothing changed.
	ErrUnreachable = errors.New("provider: Meta unreachable")
	// ErrPINRefused: Meta answered the PIN's request with an error that says neither that the PIN is wrong nor why.
	ErrPINRefused = errors.New("provider: the PIN's request was refused")
	// ErrMediaUnavailable: Meta no longer serves the attachment.
	ErrMediaUnavailable = errors.New("provider: media unavailable")
	// ErrRejected: Meta refused the message; it was certainly not sent.
	ErrRejected = errors.New("provider: message refused")
	// ErrNotFound: the thread is not in the backup.
	ErrNotFound = errors.New("provider: not in the backup")
)

// ---------------------------------------------------------------- sign-in

// InputKind says what a Login call carries.
type InputKind string

// Login input kinds.
const (
	InputStart      InputKind = "start"
	InputPassword   InputKind = "password"
	InputChoose     InputKind = "choose"
	InputCode       InputKind = "code"
	InputCaptcha    InputKind = "captcha" // Code holds the characters she typed
	InputAnotherWay InputKind = "another_way"
	InputWait       InputKind = "wait"
)

// LoginInput is one answer passed to messagix. Its secrets never print: see
// String and GoString.
type LoginInput struct {
	Kind     InputKind
	Username string
	Password string
	Method   Method
	Code     string
}

// String names the kind only, so a stray %v or %+v cannot log a secret.
func (in LoginInput) String() string { return "provider.LoginInput{" + string(in.Kind) + "}" }

// GoString is String, so %#v cannot log a secret either.
func (in LoginInput) GoString() string { return in.String() }

// StepKind is what messagix asks for next.
type StepKind string

// Login step kinds (edge cases 7.3).
const (
	StepPassword StepKind = "password" // user-input step with username and password fields
	StepChoose   StepKind = "choose"   // select step for the MFA or verification method
	StepCode     StepKind = "code"     // 2FA code or backup code step
	StepCaptcha  StepKind = "captcha"  // Meta's text captcha: its picture, and the characters typed from it
	StepApproval StepKind = "approval" // DisplayAndWait step afad_wait
	StepDone     StepKind = "done"     // signed in
)

// Method is a way Meta offers to confirm a sign-in.
type Method string

// Methods Just Bloom supports (edge cases 7.1), and examples Meta offers that
// it does not. Any method not in the supported five is never offered.
const (
	MethodApp      Method = "app"
	MethodSMS      Method = "sms"
	MethodWhatsApp Method = "whatsapp"
	MethodApprove  Method = "approve"
	MethodBackup   Method = "backup"

	MethodGoogle  Method = "google"
	MethodPasskey Method = "passkey"
)

// SupportedMethods is the order the sheet lists methods in (MS18 to MS22).
var SupportedMethods = []Method{MethodApp, MethodSMS, MethodWhatsApp, MethodApprove, MethodBackup}

// Supported reports whether Just Bloom can use the method.
func (m Method) Supported() bool {
	for _, s := range SupportedMethods {
		if m == s {
			return true
		}
	}
	return false
}

// CodeKind is where the security code comes from.
type CodeKind string

// Code kinds (MS23 to MS27).
const (
	CodeApp      CodeKind = "app"
	CodeSMS      CodeKind = "sms"
	CodeWhatsApp CodeKind = "whatsapp"
	CodeBackup   CodeKind = "backup"
	CodeOther    CodeKind = "other"
)

// Account is the signed-in Facebook account.
type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// LoginStep is messagix's next step, mapped from bridgev2.LoginStep.
type LoginStep struct {
	Kind StepKind
	// Methods offered, for StepChoose; may include unsupported ones.
	Methods []Method
	// CodeKind, for StepCode.
	CodeKind CodeKind
	// CanCancel: Meta allows another way (MS28), for StepCode and StepApproval.
	CanCancel bool
	// Account, for StepDone.
	Account Account
	// Captcha, for StepCaptcha.
	Captcha Captcha
}

// Captcha is Meta's text captcha as the sheet shows it: data URLs. Audio is empty when Meta's has no type a browser plays.
type Captcha struct {
	Image string `json:"image"`
	Audio string `json:"audio,omitempty"`
}

// LoginErrorCode is a messagix loginerrors code (edge cases 2.1).
type LoginErrorCode string

// messagix login error codes (pkg/messagix/loginerrors), plus the Bloks
// captcha states and Unknown, which the 7.3 table maps the same way.
const (
	ErrCodeMissingCookies        LoginErrorCode = "MissingCookies"
	ErrCodeChallenge             LoginErrorCode = "Challenge"
	ErrCodeConsent               LoginErrorCode = "Consent"
	ErrCodeCheckpoint            LoginErrorCode = "Checkpoint"
	ErrCodeTokenInvalidated      LoginErrorCode = "TokenInvalidated"
	ErrCodePhoneNumber           LoginErrorCode = "PhoneNumber"
	ErrCodeInvalidUsername       LoginErrorCode = "InvalidUsername"
	ErrCodeAFADStopped           LoginErrorCode = "AFADStopped"
	ErrCodeMandatoryOAuth        LoginErrorCode = "MandatoryOAuth"
	ErrCodeNoSupportedMFA        LoginErrorCode = "NoSupportedMFA"
	ErrCodeReCaptcha             LoginErrorCode = "ReCaptcha"
	ErrCodeNoSMSAvailable        LoginErrorCode = "NoSMSAvailable"
	ErrCodeMandatoryPasskey      LoginErrorCode = "MandatoryPasskey"
	ErrCodeTokenExchange         LoginErrorCode = "TokenExchange"
	ErrCodeRateLimited           LoginErrorCode = "RateLimited"
	ErrCodeAccountSuspended      LoginErrorCode = "AccountSuspended"
	ErrCodeHistoryPINLimit       LoginErrorCode = "HistoryPINLimit"
	ErrCodeInboxLoadFailed       LoginErrorCode = "InboxLoadFailed"
	ErrCodeClientHTTPFailed      LoginErrorCode = "ClientHTTPFailed"
	ErrCodePasswordResetRequired LoginErrorCode = "PasswordResetRequired"
	ErrCodeAccountRecovery       LoginErrorCode = "AccountRecovery"
	ErrCodeUninformative         LoginErrorCode = "Uninformative"

	ErrCodeTextCaptcha   LoginErrorCode = "TextCaptcha"   // Bloks text captcha
	ErrCodeSilentCaptcha LoginErrorCode = "SilentCaptcha" // a silent captcha that did not clear
	ErrCodeUnknown       LoginErrorCode = "Unknown"
)

// LoginError is a typed messagix login error. It carries the code only:
// messagix's own text is never kept or forwarded (edge cases 12.12).
type LoginError struct {
	Code LoginErrorCode
	// Step is messagix's own name of a step Just Bloom cannot finish ("choose_contact_point"), for the log only.
	Step string
}

func (e *LoginError) Error() string { return "provider: login error " + string(e.Code) }

// Is matches another *LoginError with the same code.
func (e *LoginError) Is(target error) bool {
	t, ok := target.(*LoginError)
	return ok && t.Code == e.Code
}

// LoginErrorCodeOf returns the code of a *LoginError in err's chain.
func LoginErrorCodeOf(err error) (LoginErrorCode, bool) {
	var le *LoginError
	if errors.As(err, &le) {
		return le.Code, true
	}
	return "", false
}

// PINResult is SubmitPIN's answer.
type PINResult struct {
	Accepted bool
	// TriesLeft is Meta's "attempts remaining" after a wrong PIN.
	TriesLeft int
}

// ---------------------------------------------------------------- threads

// ThreadType is messagix's table.ThreadType number (edge cases 2.1).
type ThreadType int

// Thread types the filter names. The adapter passes messagix's number through
// unchanged; every number not kept by internal/filter is dropped.
const (
	ThreadOneToOne                   ThreadType = 1
	ThreadGroup                      ThreadType = 2
	ThreadMarketplace                ThreadType = 5
	ThreadTincanOneToOne             ThreadType = 7
	ThreadCarrierMessagingOneToOne   ThreadType = 10
	ThreadTincanOneToOneDisappearing ThreadType = 13
	ThreadPageFollowUp               ThreadType = 14
	ThreadEncryptedOverWAOneToOne    ThreadType = 15
	ThreadEncryptedOverWAGroup       ThreadType = 16
	ThreadCommunityFirst             ThreadType = 17
	ThreadCommunityLast              ThreadType = 26
	// ThreadAIBot stands for messagix's AI_BOT, whose number the ticket does
	// not record. The adapter maps table.AI_BOT here. It is negative so it
	// can never collide with a real number the filter keeps.
	ThreadAIBot ThreadType = -1
)

// Folder is the inbox folder a thread sits in.
type Folder string

// Folders. An unknown folder is dropped.
const (
	FolderInbox    Folder = "inbox"
	FolderArchive  Folder = "archive"
	FolderRequests Folder = "requests" // message requests
	FolderSpam     Folder = "spam"
	FolderOther    Folder = "other"
)

// PeerKind is what the other side of a one-to-one thread is.
type PeerKind string

// Peer kinds. Unknown counts as not a person.
const (
	PeerPerson   PeerKind = "person"
	PeerPage     PeerKind = "page"
	PeerBusiness PeerKind = "business"
	PeerAI       PeerKind = "ai" // Meta AI
	PeerUnknown  PeerKind = "unknown"
)

// Thread is what the connector knows about one thread.
type Thread struct {
	ID       string
	Type     ThreadType
	Folder   Folder
	PeerID   string // the other person's Facebook id
	PeerKind PeerKind
	PeerName string // the person's Facebook name
	// Encrypted: the thread runs over the encrypted-chat device.
	Encrypted bool
	// Timer is the chat's disappearing-message timer; zero for none.
	Timer time.Duration
}

// ---------------------------------------------------------------- messages

// ContentKind is what a message holds.
type ContentKind string

// Content kinds. Reaction, receipt, typing and admin notices store nothing.
const (
	ContentText        ContentKind = "text"
	ContentVoice       ContentKind = "voice"
	ContentPhoto       ContentKind = "photo"
	ContentVideo       ContentKind = "video"
	ContentFile        ContentKind = "file"
	ContentAudioFile   ContentKind = "audio_file"
	ContentSticker     ContentKind = "sticker"
	ContentGIF         ContentKind = "gif"
	ContentLocation    ContentKind = "location"
	ContentContact     ContentKind = "contact"
	ContentPoll        ContentKind = "poll"
	ContentCall        ContentKind = "call"
	ContentSharedPost  ContentKind = "shared_post"
	ContentPayment     ContentKind = "payment"
	ContentReaction    ContentKind = "reaction"
	ContentReceipt     ContentKind = "receipt"
	ContentTyping      ContentKind = "typing"
	ContentAdmin       ContentKind = "admin" // theme, nickname and other admin notices
	ContentUnsupported ContentKind = "unsupported"
)

// MediaRef is an attachment handle for Download.
type MediaRef struct {
	ID   string // opaque to everything but the adapter
	Size int64  // bytes, when Meta says
	MIME string // when Meta says
	Gone bool   // Meta no longer serves it
}

// Content is a message's payload.
type Content struct {
	Kind         ContentKind
	Text         string
	Caption      string
	ContactName  string
	PollQuestion string
	Media        *MediaRef // voice messages
}

// Message is one message in a thread, live or from history.
type Message struct {
	ThreadID string
	ID       string
	FromSelf bool // sent from the advocate's own phone
	SentAt   time.Time
	Content  Content
	ViewOnce bool
	// Undecryptable: Meta's placeholder for a message it could not decrypt.
	Undecryptable bool
	// ExpiresAt, for a disappearing message; zero for none.
	ExpiresAt time.Time
	// Timer, a per-message disappearing timer from SentAt; zero for none.
	Timer time.Duration
}

// Edit replaces a message's text.
type Edit struct {
	ThreadID   string
	MessageID  string
	Text       string
	TargetKind ContentKind
}

// Unsend is a message removed for everyone (the Lightspeed delete or the
// encrypted revoke, both delete types).
type Unsend struct {
	ThreadID   string
	MessageIDs []string
	Encrypted  bool
}

// Notice is a reaction, read receipt, typing or admin notice. It stores
// nothing; it exists so the fake can play one and tests can prove it.
type Notice struct {
	ThreadID string
	Kind     ContentKind
}

// PageRequest asks for one history page.
type PageRequest struct {
	ThreadID string
	Before   string // cursor from the previous page; empty for the newest
	Count    int
}

// Reading is what came of asking Meta for one page of the inbox or the archive.
type Reading struct {
	Asked    bool `json:"asked"`    // the request went out
	Answered bool `json:"answered"` // the answer had chats, or a range, of the folder that was asked for
	Failed   bool `json:"failed"`   // the answer said that the task failed
	Range    bool `json:"range"`    // Meta gave a range of that folder, with the answer or pushed right after it
	Pushed   bool `json:"pushed"`   // ... pushed
	Chats    int  `json:"chats"`
	NoMore   bool `json:"noMore"`  // Meta's range says there is nothing before: there was no further page to ask for
	First    bool `json:"first"`   // of the inbox: no range was known, so the first page was asked for
	NoPlace  bool `json:"noPlace"` // Meta named no place for the folder: nothing could be asked
}

// HistoryPage is one page of past messages, newest first.
type HistoryPage struct {
	ThreadID string
	Messages []Message
	Before   string // cursor for the next (older) page
	Done     bool
	Lost     int      // records with nothing to keep: no id or no time
	Unsent   []string // message ids the backup shows unsent for everyone: never stored, and never back (T120 step 6)
}

// SendResult is Send's answer. An encrypted send's id is final at once; a
// Lightspeed send answers its offline id (Final false), and a later
// EventSent carries the final id.
type SendResult struct {
	ThreadID  string
	MessageID string
	Final     bool
}

// SendUpdate is the outcome of a send that was not final at once.
type SendUpdate struct {
	ThreadID  string
	PendingID string
	FinalID   string // EventSent
	Code      string // EventSendFailed: a fixed reason code
}

// StopReason is why a connected session needs a person (T65 C3).
type StopReason string

// Stop reasons.
const (
	StopSignedOut   StopReason = "signed_out"
	StopCheckNeeded StopReason = "check_needed"
	StopBlocked     StopReason = "blocked"
)

// EventKind says which field of an Event is set.
type EventKind string

// Event kinds.
const (
	EventThread      EventKind = "thread"
	EventMessage     EventKind = "message"
	EventEdit        EventKind = "edit"
	EventUnsend      EventKind = "unsend"
	EventNotice      EventKind = "notice"
	EventHistoryPage EventKind = "history_page"
	EventSent        EventKind = "sent"
	EventSendFailed  EventKind = "send_failed"
	EventStopped     EventKind = "stopped"
	// EventReconnect: the connection needs a full reconnect (at most one an hour).
	EventReconnect EventKind = "reconnect"
	// EventLost: the library took a message it could not read and gave the
	// connector nothing to keep. It is counted for the operator (T65 C2).
	EventLost EventKind = "lost"
	// EventWait: Meta wants no connect for a while. Wait is how long, or 0 when Meta did not say (edge cases 6.3, 8.4).
	EventWait EventKind = "wait"
)

// Event is one thing that happened in the session.
type Event struct {
	Kind    EventKind
	Thread  *Thread
	Message *Message
	Edit    *Edit
	Unsend  *Unsend
	Notice  *Notice
	Page    *HistoryPage // what Meta pushes at connect, as history
	Send    *SendUpdate
	Stop    StopReason
	Wait    time.Duration
	// Ack, when set, is called exactly once with whether everything the event
	// carries is committed to the vault. An encrypted message is acknowledged
	// to Meta only after Ack(true) (edge cases 6.2).
	Ack func(committed bool) `json:"-"`
}

// TookRow names the vault marker of a chat the session took a message of: written in the commit that queues
// its first message or sets one aside. When the chat moves to requests or spam, its edits and unsends still
// pass, and nothing else of it (T120.md, "Message requests"). A vault answers for it with Has(name).
func TookRow(thread string) string { return "s:took:" + thread }
