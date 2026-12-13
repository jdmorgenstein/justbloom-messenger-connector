// Package meta is the real provider.Provider over messagix (mautrix-meta
// v0.2611.0, pkg/messagix) and whatsmeow (T120 edge cases 4). It uses them as
// libraries through their public API; it imports neither pkg/connector nor
// pkg/msgconv. Where it follows how those packages do something, NOTICE says so.
//
// Sign-in uses messenger-lite (the iOS Messenger API). Nothing here has run
// against a real account: that is S2's (edge cases 6.4). What the library
// leaves unknown is marked "unknown:" where it matters.
package meta

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/whatsmeow"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/event"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/bloks"
	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/store"
)

// Mode is the sign-in mode (edge cases 4). AndroidMode is kept for S2 to compare.
const (
	Mode        = types.MessengerLiteIOS
	AndroidMode = types.MessengerLiteAndroid
)

// Vault is the session's vault (service.Vault).
type Vault interface {
	Commit(ctx context.Context, puts map[string][]byte, dels []string) error
}

// login is the l:login row: what restores a session with no new sign-in.
type login struct {
	Platform      types.Platform        `json:"platform"`
	Cookies       *cookies.Cookies      `json:"cookies"`
	NativeSession *types.NativeSession  `json:"nativeSession,omitempty"`
	HistoryDevice *securehistory.Device `json:"historyDevice,omitempty"`
}

// lightspeed is the part of messagix.Client that sends tasks (a fake in tests).
type lightspeed interface {
	ExecuteTasks(ctx context.Context, tasks ...socket.Task) (*table.LSTable, error)
	WaitUntilCanSendMessages(ctx context.Context, timeout time.Duration) error
}

// archive is the part of securehistory.Client that reads the backup (a fake in tests).
type archive interface {
	FetchMessages(ctx context.Context, device *securehistory.Device, threadID string, before bool, timestampMS int64, count int) (*securehistory.MessageRange, error)
}

// uploader is the part of securehistory.Client that writes the backup (a fake in tests).
type uploader interface {
	UploadSentMessage(ctx context.Context, msg *securehistory.MinosSentMessage) error
}

// Provider is one Facebook account over messagix and whatsmeow.
type Provider struct {
	log   zerolog.Logger
	vault Vault
	store *store.Store

	mu          sync.Mutex
	client      *messagix.Client // the sign-in client, then the session's client
	tasks       lightspeed
	moreThreads func(ctx context.Context, group int64) (*socket.KeyStoreData, *table.LSTable, error) // nil: the client's
	archive     archive
	uploads     uploader
	saved       *login
	selfID      int64
	e2ee        *whatsmeow.Client
	events      chan provider.Event
	threads     map[string]provider.Thread
	hybrid      map[int64]int64 // Lightspeed thread key -> encrypted thread id
	contacts    map[int64]contact
	told        map[string]provider.Thread // threads the session was told, as they were
	inThread    map[string]string          // a Lightspeed message id -> its thread, for edits
	ids         []string
	cursors     map[string]time.Time
	liveStart   time.Time // from Just Bloom's "ready" answer: an unencrypted chat with no cursor is read back to it
	histStart   time.Time // from the same answer: the backup is read back to it and nothing before it goes out
	mark        time.Time // s:mark: up to when every direct chat was read (reading.go)
	archiveKept int64     // s:archive: the archive's place as the vault has it
	archiveRead bool      // ... and whether it was once read back to the live start
	reading     time.Time // when the reading on that is going on started; zero when none is
	pushAt      time.Time // where the latest committed push of Lightspeed's own stream lets the mark go
	uncommitted int       // pushes handed over and not committed yet
	catchingUp  bool      // messagix reconnected by itself and what came since its cursor is not committed yet
	reconnects  int       // ... counted, so a push from before it does not end it
	intake      []held    // committed, not handed over yet, oldest first
	intakeSize  int
	intakeLimit int
	seq         int
	storing     sync.Mutex      // one commit of intake rows at a time, in order
	looping     sync.Mutex      // one intake loop at a time
	gaps        map[string]*gap // by thread
	requests    []request       // held encrypted requests, oldest first
	dropped     int             // requestsDropped not told yet
	gapWait     time.Duration
	asides      map[string][]byte // rows an earlier version set aside, tried once more
	labels      map[provider.Method]string
	resending   bool
	resendWait  time.Duration
	breaks      func(id string) // tests: a message that breaks the reader
	initial     *table.LSTable
	lastStep    string // the last step id Meta returned, to name the next input's fields
	backup      *securehistory.Backup
	life        context.Context // ends with Close
	end         context.CancelFunc
	signedIn    bool                   // a sign-in of this process: only its connect registers a device
	refused     bool                   // the encrypted connection refused the device, and has not come up since
	refusedKept bool                   // ... as the vault has it
	keeping     sync.Mutex             // one commit of it at a time
	made        func(*messagix.Client) // tests: a client's network
	seen        func(what, id string)  // the S2 proof's, told what comes in (seen.go)
	ranges      map[int64]threadRange  // what the S2 proof's listener is there for: page positions, by parent (reading.go)
	parents     map[string]int64       // ... and the parent of each folder Meta named
	synced      bool                   // ... and whether Lightspeed's own push stream is all that comes now
	fetched     map[int64]gap          // ... and what was asked for a gap last, by chat
	archiving   bool                   // ... and that what comes is about the archive
	changed     chan struct{}          // closed and replaced when threads or contacts change
}

var _ provider.Provider = (*Provider)(nil)

// New makes the provider over the session's vault rows (nil for a new sign-in).
// messagix and whatsmeow log through the allowlist only (edge cases 4, Logging).
func New(_ context.Context, rows map[string][]byte, v Vault, log *logx.Logger) (*Provider, error) {
	var p *Provider
	zl := zerolog.New(log.Library(func() { go p.emit(p.alive(), provider.Event{Kind: provider.EventLost}) })).Level(zerolog.WarnLevel)
	p = &Provider{log: zl, vault: v, store: store.New(rows, v), events: make(chan provider.Event), threads: map[string]provider.Thread{}, hybrid: map[int64]int64{}, contacts: map[int64]contact{}, told: map[string]provider.Thread{}, intakeLimit: intakeBytes, asides: map[string][]byte{}, gaps: map[string]*gap{}, gapWait: 2 * time.Second, resendWait: 30 * time.Second, inThread: map[string]string{}, cursors: map[string]time.Time{}, labels: map[provider.Method]string{}, changed: make(chan struct{})}
	if raw := rows["l:login"]; len(raw) > 0 {
		var l login
		if err := json.Unmarshal(raw, &l); err != nil {
			return nil, err
		}
		p.saved = &l
	}
	p.store.Unreadable = p.unreadable
	p.store.CommitFailed = p.resendSoon
	p.loadIntake(rows)
	p.loadGaps(rows)
	p.loadRequests(rows)
	p.loadReading(rows)
	_, p.refusedKept = rows[refusedRow]
	p.refused = p.refusedKept
	for name, value := range rows {
		if strings.HasPrefix(name, asidePrefix) {
			p.asides[name] = value
		}
	}
	return p, nil
}

func (p *Provider) config() *messagix.Config {
	return &messagix.Config{LogRedactedLoginResponses: false}
}

// Login implements provider.Provider: one messagix DoLoginSteps call.
func (p *Provider) Login(ctx context.Context, in provider.LoginInput) (provider.LoginStep, error) {
	p.mu.Lock()
	if p.client == nil || in.Kind == provider.InputStart {
		p.client = p.newClient(Mode)
		p.lastStep = ""
	}
	client, last := p.client, p.lastStep
	p.mu.Unlock()
	input, err := p.inputFor(in, last)
	if err != nil {
		return provider.LoginStep{}, err
	}
	if in.Kind == provider.InputAnotherWay {
		// Meta's own "Try another way", then the step it leads to.
		if err := client.MessengerLite.CancelLoginStep(ctx); err != nil {
			return provider.LoginStep{}, mapError(err)
		}
	}
	step, newCookies, err := client.MessengerLite.DoLoginSteps(ctx, input)
	clear(input)
	if err != nil {
		return provider.LoginStep{}, mapError(err)
	}
	if step != nil {
		p.mu.Lock()
		p.lastStep = step.StepID
		p.mu.Unlock()
		return p.stepOf(step)
	}
	// Signed in: a fresh client with the session's cookies loads the inbox (as the bridge's loginWithCookies).
	session := client.MessengerLite.GetNativeSession()
	next := p.newClient(Mode)
	next.GetCookies().UpdateValues(newCookies.GetAll())
	next.MessengerLite.SetNativeSession(session)
	user, initial, err := next.LoadMessagesPage(ctx)
	if err != nil {
		return provider.LoginStep{}, mapInboxError(err)
	}
	p.mu.Lock()
	p.client, p.tasks, p.archive, p.uploads = next, next, next.GetSecureHistoryClient(), next.GetSecureHistoryClient()
	p.selfID = user.GetFBID()
	p.initial, p.signedIn = initial, true
	p.saved = &login{Platform: Mode, Cookies: next.GetCookies(), NativeSession: session}
	p.mu.Unlock()
	p.tellSeen(SeenInbox, strconv.FormatInt(user.GetFBID(), 10))
	return provider.LoginStep{Kind: provider.StepDone, Account: provider.Account{ID: strconv.FormatInt(user.GetFBID(), 10), Name: user.GetName()}}, nil
}

// inputFor names the user input after the step Meta asked for.
func (p *Provider) inputFor(in provider.LoginInput, last string) (map[string]string, error) {
	switch in.Kind {
	case provider.InputStart, provider.InputWait, provider.InputAnotherWay:
		return nil, nil
	case provider.InputPassword:
		if strings.HasSuffix(last, ".password") {
			return map[string]string{"password": in.Password}, nil
		}
		return map[string]string{"username": in.Username, "password": in.Password}, nil
	case provider.InputChoose:
		label, ok := p.methodLabel(in.Method)
		if !ok {
			return nil, &provider.LoginError{Code: provider.ErrCodeNoSupportedMFA}
		}
		return map[string]string{"mfatype": label}, nil
	case provider.InputCode:
		field := map[string]string{"totp": "totp_code", "sms": "sms_code", "whatsapp": "whatsapp_code", "backup_code": "backup_code", "otp_code": "otp_code"}[last[strings.LastIndex(last, ".")+1:]]
		if field == "" {
			field = "otp_code"
		}
		return map[string]string{field: in.Code}, nil
	case provider.InputCaptcha:
		return map[string]string{"captcha_code": in.Code}, nil
	}
	return nil, errors.New("meta: unknown input")
}

func (p *Provider) methodLabel(m provider.Method) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.labels[m]
	return v, ok
}

// classify is bloks' classifyMFAMethod, onto our method names.
func classify(label string) (provider.Method, bool) {
	l := strings.ToLower(strings.Join(strings.Fields(label), " "))
	switch {
	case strings.Contains(l, "google"):
		return provider.MethodGoogle, false
	case strings.Contains(l, "passkey"):
		return provider.MethodPasskey, false
	case strings.Contains(l, "authentication app"), strings.Contains(l, "authenticator app"):
		return provider.MethodApp, true
	case strings.Contains(l, "text message"), strings.Contains(l, "sms"):
		return provider.MethodSMS, true
	case strings.Contains(l, "whatsapp"):
		return provider.MethodWhatsApp, true
	case strings.Contains(l, "backup code"):
		return provider.MethodBackup, true
	case strings.Contains(l, "another device"), strings.Contains(l, "notification"):
		return provider.MethodApprove, true
	}
	return "", false
}

func (p *Provider) stepOf(step *bridgev2.LoginStep) (provider.LoginStep, error) {
	name := step.StepID[strings.LastIndex(step.StepID, ".")+1:]
	switch name {
	case "email_password", "password":
		return provider.LoginStep{Kind: provider.StepPassword}, nil
	case "mfa_type":
		var methods []provider.Method
		if step.UserInputParams != nil {
			for _, f := range step.UserInputParams.Fields {
				for _, label := range f.Options {
					if m, ok := classify(label); ok {
						methods = append(methods, m)
						p.mu.Lock()
						p.labels[m] = label
						p.mu.Unlock()
					}
				}
			}
		}
		if len(methods) == 0 {
			return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeNoSupportedMFA}
		}
		return provider.LoginStep{Kind: provider.StepChoose, Methods: methods}, nil
	case "totp":
		return provider.LoginStep{Kind: provider.StepCode, CodeKind: provider.CodeApp, CanCancel: canCancel(step)}, nil
	case "sms":
		return provider.LoginStep{Kind: provider.StepCode, CodeKind: provider.CodeSMS, CanCancel: canCancel(step)}, nil
	case "whatsapp":
		return provider.LoginStep{Kind: provider.StepCode, CodeKind: provider.CodeWhatsApp, CanCancel: canCancel(step)}, nil
	case "backup_code":
		return provider.LoginStep{Kind: provider.StepCode, CodeKind: provider.CodeBackup, CanCancel: canCancel(step)}, nil
	case "otp_code":
		return provider.LoginStep{Kind: provider.StepCode, CodeKind: provider.CodeOther, CanCancel: canCancel(step)}, nil
	case "afad_wait":
		return provider.LoginStep{Kind: provider.StepApproval, CanCancel: canCancel(step)}, nil
	case "captcha":
		if c, ok := captchaOf(step); ok {
			return provider.LoginStep{Kind: provider.StepCaptcha, Captcha: c}, nil
		}
		return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeTextCaptcha}
	case "recaptcha":
		return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeReCaptcha}
	case "google_oauth":
		return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeMandatoryOAuth}
	}
	// A dialog, an account or contact-point choice, or anything new: Just Bloom cannot finish it here (MS47).
	return provider.LoginStep{}, &provider.LoginError{Code: provider.ErrCodeChallenge, Step: name}
}

// The largest captcha files passed on, and the audio types a browser plays. Pictures are told by their own bytes.
const (
	maxCaptchaImage = 256 << 10
	maxCaptchaAudio = 1 << 20
)

var captchaImages = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}
var captchaAudio = map[string]bool{"audio/mpeg": true, "audio/mp3": true, "audio/ogg": true, "audio/wav": true, "audio/x-wav": true, "audio/wave": true, "audio/mp4": true, "audio/aac": true}

// captchaOf is the captcha step's picture and audio; false when there is no picture to show.
func captchaOf(step *bridgev2.LoginStep) (provider.Captcha, bool) {
	var c provider.Captcha
	if step.UserInputParams == nil {
		return c, false
	}
	for _, a := range step.UserInputParams.Attachments {
		if a == nil || len(a.Content) == 0 {
			continue
		}
		data := func(kind string) string {
			return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(a.Content)
		}
		switch a.Type {
		case event.MsgImage:
			if kind := http.DetectContentType(a.Content); captchaImages[kind] && len(a.Content) <= maxCaptchaImage {
				c.Image = data(kind)
			}
		case event.MsgAudio:
			if kind, _, err := mime.ParseMediaType(a.Info.MimeType); err == nil && captchaAudio[kind] && len(a.Content) <= maxCaptchaAudio {
				c.Audio = data(kind)
			}
		}
	}
	return c, c.Image != ""
}

func canCancel(step *bridgev2.LoginStep) bool {
	return step.UserInputParams != nil && step.UserInputParams.CanCancel || step.DisplayAndWaitParams != nil && step.DisplayAndWaitParams.CanCancel
}

var errorCodes = map[string]provider.LoginErrorCode{
	"FI.MAU.META_MISSING_COOKIES":       provider.ErrCodeMissingCookies,
	"FI.MAU.META_CHALLENGE_ERROR":       provider.ErrCodeChallenge,
	"FI.MAU.META_CONSENT_ERROR":         provider.ErrCodeConsent,
	"FI.MAU.META_CHECKPOINT_ERROR":      provider.ErrCodeCheckpoint,
	"FI.MAU.META_TOKEN_ERROR":           provider.ErrCodeTokenInvalidated,
	"FI.MAU.META_PHONE_NUMBER":          provider.ErrCodePhoneNumber,
	"FI.MAU.META_MATRIX_ID":             provider.ErrCodeInvalidUsername,
	"FI.MAU.META_AFAD_STOPPED":          provider.ErrCodeAFADStopped,
	"FI.MAU.META_OAUTH_MANDATORY":       provider.ErrCodeMandatoryOAuth,
	"FI.MAU.META_NO_SUPPORTED_MFA":      provider.ErrCodeNoSupportedMFA,
	"FI.MAU.META_GOOGLE_RECAPTCHA":      provider.ErrCodeReCaptcha,
	"FI.MAU.META_NO_SMS_AVAILABLE":      provider.ErrCodeNoSMSAvailable,
	"FI.MAU.META_PASSKEY_MANDATORY":     provider.ErrCodeMandatoryPasskey,
	"FI.MAU.META_TOKEN_EXCHANGE_FAILED": provider.ErrCodeTokenExchange,
	"FI.MAU.META_RATE_LIMITED":          provider.ErrCodeRateLimited,
	"FI.MAU.META_ACCOUNT_SUSPENDED":     provider.ErrCodeAccountSuspended,
	"FI.MAU.META_HISTORY_PIN_EXHAUSTED": provider.ErrCodeHistoryPINLimit,
	"FI.MAU.META_INBOX_LOAD_FAILED":     provider.ErrCodeInboxLoadFailed,
	"FI.MAU.META_CLIENT_HTTP_FAILED":    provider.ErrCodeClientHTTPFailed,
	"FI.MAU.META_UNINFORMATIVE_ERROR":   provider.ErrCodeUninformative,
}

// mapError turns messagix's errors into the provider's codes; Meta's own text never travels on.
func mapError(err error) error {
	if errors.Is(err, bridgev2.ErrLoginStepCancelled) || errors.Is(err, context.Canceled) {
		return provider.ErrLoginCancelled
	}
	if errors.As(err, &bloks.CheckpointError{}) {
		return &provider.LoginError{Code: provider.ErrCodeCheckpoint}
	}
	if code := stopCode(err); code != "" {
		return &provider.LoginError{Code: code}
	}
	if httpclient.IsClientHTTPError(err) {
		return provider.ErrUnreachable
	}
	var re bridgev2.RespError
	if errors.As(err, &re) {
		if code, ok := errorCodes[re.ErrCode]; ok {
			return &provider.LoginError{Code: code}
		}
		switch upper := strings.ToUpper(re.ErrCode); {
		case strings.Contains(upper, "PASSWORD_RESET"):
			return &provider.LoginError{Code: provider.ErrCodePasswordResetRequired}
		case strings.Contains(upper, "RECOVERY"):
			return &provider.LoginError{Code: provider.ErrCodeAccountRecovery}
		case strings.Contains(upper, "CAPTCHA"):
			return &provider.LoginError{Code: provider.ErrCodeSilentCaptcha}
		}
	}
	return &provider.LoginError{Code: provider.ErrCodeUnknown}
}

func mapInboxError(err error) error {
	if code := stopCode(err); code != "" {
		return &provider.LoginError{Code: code}
	}
	return &provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}
}

// CancelLogin abandons a sign-in that has not finished. Nothing is signed in
// yet, so forgetting the client and its Bloks browser is all there is to do.
func (p *Provider) CancelLogin(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.saved == nil {
		p.client, p.lastStep = nil, ""
	}
	return nil
}

// SavedLogin is the l:login row (service.Persister).
func (p *Provider) SavedLogin() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.saved == nil {
		return nil, errors.New("meta: not signed in")
	}
	return json.Marshal(p.saved)
}

// Resume implements provider.Provider.
func (p *Provider) Resume(cursors map[string]time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range cursors {
		p.cursors[k] = v
	}
}

// LiveStart is the time from which messages are live (Just Bloom's "ready" answer, kept in the vault by the
// service). An unencrypted chat with no cursor is read back to it, with a gap row for what Meta did not bring.
func (p *Provider) LiveStart(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.liveStart = t
}

// HistoryStart is the time before which nothing is stored (Just Bloom's "ready" answer, kept in the vault by the
// service). A chat's backup reading ends at the first page that reaches it.
func (p *Provider) HistoryStart(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.histStart = t
}

// Connect implements provider.Provider: the inbox, the encrypted-chat device
// (registered and committed once) with its client, and the Lightspeed socket.
func (p *Provider) Connect(ctx context.Context) error {
	p.mu.Lock()
	saved, client, initial, fresh := p.saved, p.client, p.initial, p.signedIn
	// signedIn stays until the sign-in's device is saved (connectE2EE): a first connect that fails before
	// that is tried again as the sign-in's, not taken for a session that lost its device.
	p.initial = nil
	p.mu.Unlock()
	if saved == nil {
		return &provider.LoginError{Code: provider.ErrCodeMissingCookies}
	}
	if !fresh && !p.store.HasDevice() {
		// A device is registered at a sign-in and never again (6.3): without one this sign-in is gone.
		return &provider.LoginError{Code: provider.ErrCodeMissingCookies}
	}
	// From here on Close ends this connect, wherever it stands.
	life, end := context.WithCancel(ctx)
	start := time.Now()
	p.mu.Lock()
	p.life, p.end, p.synced, p.ranges, p.pushAt, p.catchingUp = life, end, false, nil, time.Time{}, false // the inbox is read on from what this connection brings
	p.mu.Unlock()
	if initial == nil {
		// A restore or a full reconnect: a client from the vault's cookies and native session, with no sign-in.
		client = p.newClient(saved.Platform)
		client.GetCookies().UpdateValues(saved.Cookies.GetAll())
		client.MessengerLite.SetNativeSession(saved.NativeSession)
		user, tbl, err := client.LoadMessagesPage(life)
		if err != nil {
			end()
			return connectError(err)
		}
		initial = tbl
		p.mu.Lock()
		if p.saved == nil || life.Err() != nil { // signed out or closed meanwhile
			p.mu.Unlock()
			end()
			return provider.ErrUnreachable
		}
		p.client, p.tasks, p.archive, p.uploads, p.selfID = client, client, client.GetSecureHistoryClient(), client.GetSecureHistoryClient(), user.GetFBID()
		p.saved.Cookies = client.GetCookies()
		p.mu.Unlock()
		p.tellSeen(SeenInbox, strconv.FormatInt(user.GetFBID(), 10))
	}
	p.tellTable(SeenLoad, initial)
	if initial != nil && !p.take(life, initial) {
		end()
		return provider.ErrUnreachable
	}
	go p.intakeLoop(life)
	go p.requestLoop(life)
	// Taken only here, so a first connect that failed before this point leaves them for the next one.
	p.mu.Lock()
	asides := p.asides
	p.asides = map[string][]byte{}
	p.mu.Unlock()
	p.redeliver(life, asides)
	client.SetEventHandler(p.handleMeta)
	if life.Err() != nil {
		return provider.ErrUnreachable
	}
	if err := client.Connect(life); err != nil {
		end()
		return err
	}
	go p.gapLoop(life)
	if err := p.connectE2EE(life, client, saved, fresh); err != nil {
		p.Close()
		return stopError(err)
	}
	if life.Err() != nil {
		// Closed while the two connections were being opened.
		p.drop(client)
		return provider.ErrUnreachable
	}
	go p.readOn(life, start)
	go p.encryptedReadOn(life)
	return nil
}

// newClient makes a client of the library.
func (p *Provider) newClient(platform types.Platform) *messagix.Client {
	client := messagix.NewClient(&cookies.Cookies{Platform: platform}, p.log, p.config())
	if p.made != nil {
		p.made(client)
	}
	return client
}

// drop closes what a connect opened after it was closed.
func (p *Provider) drop(client *messagix.Client) {
	p.mu.Lock()
	e2ee := p.e2ee
	p.e2ee = nil
	p.mu.Unlock()
	if e2ee != nil {
		e2ee.Disconnect()
	}
	client.Disconnect()
}

func (p *Provider) connectE2EE(ctx context.Context, client *messagix.Client, saved *login, fresh bool) error {
	if fresh && p.store.HasDevice() {
		// The rows are an earlier sign-in's (a refused one, or the one a renewal replaces): never used again (6.3).
		if err := p.store.Forget(ctx); err != nil {
			return err
		}
	}
	isNew := !p.store.HasDevice()
	if isNew && !fresh {
		return &provider.LoginError{Code: provider.ErrCodeMissingCookies}
	}
	device := p.store.NewDevice()
	if isNew {
		if saved.NativeSession != nil {
			device.FacebookUUID = saved.NativeSession.DeviceID
		} else {
			device.FacebookUUID = client.MessengerLite.GetSuggestedDeviceID()
		}
	} else {
		var err error
		if device, err = p.store.LoadDevice(); err != nil {
			return err
		}
	}
	client.SetDevice(device)
	if isNew {
		if err := client.RegisterE2EE(ctx, p.selfID); err != nil {
			return err
		}
		// Committed to the vault before "Connected" (criterion 10).
		if err := device.Save(ctx); err != nil {
			return err
		}
		p.mu.Lock()
		p.signedIn = false // a device is registered at a sign-in and never again (6.3)
		p.mu.Unlock()
	}
	e2ee, err := client.PrepareE2EEClient()
	if err != nil {
		return err
	}
	// Edge cases 6.2: no receipt before the handler's success, and a decrypted text survives a restart.
	e2ee.SynchronousAck = true
	e2ee.EnableDecryptedEventBuffer = true
	e2ee.AddEventHandlerWithSuccessStatus(func(evt any) bool { return p.handleClient(e2ee, evt) })
	e2ee.AutoReconnectHook = p.redial
	p.mu.Lock()
	p.e2ee = e2ee // before it connects, so that Close reaches it
	p.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := e2ee.ConnectContext(ctx); err != nil {
		return err
	}
	if ctx.Err() != nil {
		e2ee.Disconnect()
		return ctx.Err()
	}
	return nil
}

// Close implements provider.Provider.
func (p *Provider) Close() {
	p.mu.Lock()
	e2ee, client, end := p.e2ee, p.client, p.end
	p.e2ee, p.end = nil, nil
	p.mu.Unlock()
	if end != nil {
		end()
	}
	if e2ee != nil {
		e2ee.Disconnect()
	}
	if client != nil && end != nil {
		client.Disconnect()
	}
}

// Logout implements provider.Provider. messagix has no call that signs a
// device out of Facebook (the bridge's LogoutRemote only forgets its device),
// so this disconnects, deletes the encrypted device and the sign-in from the
// vault, and never claims that Meta confirmed it: the screen shows MS69.
func (p *Provider) Logout(ctx context.Context) (bool, error) {
	p.Close()
	var err error
	if p.store.HasDevice() {
		err = p.store.Forget(ctx)
	}
	p.mu.Lock()
	p.saved, p.client = nil, nil
	p.mu.Unlock()
	return false, errors.Join(err, p.vault.Commit(ctx, nil, []string{"l:login", refusedRow}))
}

// Events implements provider.Provider.
func (p *Provider) Events() <-chan provider.Event { return p.events }

func (p *Provider) alive() context.Context {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.life == nil {
		return context.Background()
	}
	return p.life
}

// emit hands an event to the session and answers whether it is committed to
// the vault. Nothing is taken as done before that (edge cases 6.2).
func (p *Provider) emit(ctx context.Context, ev provider.Event) bool {
	done := make(chan bool, 1)
	ev.Ack = func(ok bool) { done <- ok }
	select {
	case p.events <- ev:
	case <-ctx.Done():
		return false
	}
	select {
	case ok := <-done:
		return ok
	case <-ctx.Done():
		return false
	}
}

func (p *Provider) notify() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *Provider) self() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strconv.FormatInt(p.selfID, 10)
}
