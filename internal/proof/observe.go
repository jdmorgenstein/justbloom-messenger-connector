package proof

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

// What the backend gets does not say how Meta sent it: pushed or read from the
// backup, waiting or refused. So the child looks at the two places where that
// can be seen, the provider's events and the vault's commits, and tells the
// parent over its pipe. A sight holds the number of a test text, fixed words
// and two keyed hashes. The hashes live in the parent's memory and are never
// written anywhere.

// texts recognises this run's test texts: a word made for the run and a number, as "k7q 1". Texts of an earlier run
// have another word. Numbers from 1001 are what is sent during the restarts in encrypted chats, from 2001 in others,
// and from 3001 in the long stretch with the connector off.
type texts struct {
	word      string
	exact, in *regexp.Regexp
}

const (
	restartBase = 1000
	stretchBase = 3000
)

// newWord is a letter, a digit and a letter: short to type, and nothing a phone corrects.
func newWord() string {
	const letters, digits = "bcdfhjkmnpqrtvwxz", "23456789"
	b := random(3)
	return string([]byte{letters[int(b[0])%len(letters)], digits[int(b[1])%len(digits)], letters[int(b[2])%len(letters)]})
}

func newTexts(word string) *texts {
	w := regexp.QuoteMeta(word)
	return &texts{word, regexp.MustCompile(`^` + w + `([0-9]{1,4})$`), regexp.MustCompile(`(?i)\b` + w + ` ?([0-9]{1,4})\b`)}
}

func (t *texts) text(n int) string { return t.word + " " + strconv.Itoa(n) }

// code is the number of a test text, whatever the phone did to its case and spaces, or 0.
func (t *texts) code(text string) int {
	m := t.exact.FindStringSubmatch(strings.ToLower(strings.Join(strings.Fields(text), "")))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// sight is one thing seen in the child.
type sight struct {
	// push: an event Meta sent; page: what it sends at a connect as past messages; backup: read from the backup,
	// and bpage: a page of it; row: committed to the vault; refused: a commit that was refused; closed: a connection;
	// inbox, socket, socket_again, socket_down, e2ee, e2ee_down, e2ee_ban, and load, pushed and gap (a message in one of
	// Lightspeed's tables, before it is committed): what internal/meta is told (seen.go); reconnect: the connector asks
	// for a new connection; login: a step of a sign-in is sent to Facebook; stop: nothing more is asked of Facebook in
	// this process, and why.
	K      string `json:"k"`
	Code   int    `json:"c,omitempty"`
	M      string `json:"m,omitempty"` // the message's id, hashed
	R      string `json:"r,omitempty"` // with its thread's
	T      string `json:"h,omitempty"` // its thread's
	Self   bool   `json:"s,omitempty"`
	Plain  bool   `json:"p,omitempty"` // of a chat that is not end-to-end encrypted
	Folder string `json:"f,omitempty"`
	Row    string `json:"w,omitempty"` // in, req, q, aside, text (a decrypted text with its session); of a stop: why
	Bad    bool   `json:"b,omitempty"` // could not be read
	Sent   int64  `json:"t,omitempty"` // when, in milliseconds
}

// how is the sight in two fixed words.
func (s sight) how() string {
	if s.K == "row" {
		return word("row_" + s.Row)
	}
	return word(s.K + "_" + s.Folder)
}

// observer writes sights. One that is nil writes nothing.
type observer struct {
	out io.Writer
	key []byte
	*texts
}

func newObserver(out io.Writer, key []byte, t *texts) *observer {
	return &observer{out, keyed(key, "observe"), t}
}

func keyed(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func (o *observer) hash(s string) string { return hex.EncodeToString(keyed(o.key, s)[:12]) }

// told is the sight of what internal/meta says: of a message "<thread>:<id>", of the inbox page the account.
func (o *observer) told(what, id string) sight {
	x := sight{K: what}
	switch what {
	case "load", "pushed", "gap":
		thread, message, _ := strings.Cut(id, ":")
		x.M, x.T = o.hash(message), o.hash(thread)
	default:
		if id != "" {
			x.M = o.hash(id)
		}
	}
	return x
}

func (o *observer) say(s sight) {
	if o == nil {
		return
	}
	b, _ := json.Marshal(s)
	_, _ = o.out.Write(append(append([]byte(seeLine), b...), '\n'))
}

const seeLine = "SEE "

// shared lets the log and the sights use one pipe, a whole line at a time.
type shared struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *shared) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// observed is the session's provider, looked at, and the gate between this process and Facebook: once Facebook asked
// for something, refused the connection or limits the account, the gate shuts. Every call behind it then answers by
// itself, and Facebook is not called again.
type observed struct {
	provider.Provider
	o      *observer
	events chan provider.Event

	mu       sync.Mutex
	folders  map[string]provider.Folder
	closing  func() // run once, after the next Close
	end      func() // ends the connection, and a connect that is under way
	why      string // why the gate is shut, or ""
	badPages int    // history requests that failed one after the other
	// What the connector and the libraries tried again by themselves, in this process; refused in the whole run.
	asked, downs, breaks, refused int
	// refusing: the vault refuses commits now (refuseFile), and the connector resets its encrypted connection itself.
	refusing func() bool
}

// watched is what internal/meta tells its listener (meta.Provider.OnSeen).
type watched interface {
	OnSeen(func(what, id string))
}

// observe looks at a provider. refused is how often the encrypted connection refused the device in the run before;
// refusing, if not nil, whether the vault refuses commits now.
func observe(p provider.Provider, o *observer, refused int, refusing func() bool) *observed {
	w := &observed{Provider: p, o: o, events: make(chan provider.Event), folders: map[string]provider.Folder{}, refused: refused, refusing: refusing}
	if m, ok := p.(watched); ok {
		m.OnSeen(w.told)
	}
	go func() {
		for ev := range p.Events() {
			w.look(ev)
			w.events <- ev
		}
	}()
	return w
}

// told is what internal/meta says. The caps are here and not only in the parent: it may be waiting for its owner.
func (w *observed) told(what, id string) {
	if what == "stopped" {
		w.stop(word(id))
		return
	}
	w.o.say(w.o.told(what, id))
	own := what == "e2ee_down" && w.refusing != nil && w.refusing()
	w.mu.Lock()
	why := ""
	over := func(n *int, most int) {
		if *n++; *n > most {
			why = connectFailed
		}
	}
	switch what {
	case "socket", "socket_again":
		w.downs = 0
	case "socket_down":
		over(&w.downs, mostDowns)
	case "e2ee_down":
		if !own { // a break of the connector's own, while the vault refuses, is no failure to stay connected
			over(&w.breaks, mostBreaks)
		}
	case "e2ee_refused":
		if w.refused++; w.refused >= 2 {
			why = "signed_out" // the second of the run, whatever came up in between
		}
	case "e2ee_ban":
		why = "blocked"
	}
	w.mu.Unlock()
	if why != "" {
		w.stop(why)
	}
}

// connectFailed is why a run ends when Facebook did not stop it: it could not connect, or not stay connected.
const connectFailed = "connect_failed"

// stop shuts the gate, and ends a connect that is under way. That Facebook stopped it is told even when it was shut already.
func (w *observed) stop(why string) {
	w.mu.Lock()
	first := w.why == ""
	tell := first || w.why == connectFailed && why != connectFailed
	if tell {
		w.why = why
	}
	end := w.end
	w.mu.Unlock()
	if tell {
		w.o.say(sight{K: "stop", Row: why})
	}
	if first {
		if end != nil {
			end()
		}
		go w.Provider.Close()
	}
}

func (w *observed) closedGate() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.why != ""
}

// stopWord is why Facebook's answer ends the run, or "" when it does not: only an unreachable Facebook may be tried again.
func stopWord(err error) string {
	code, ok := provider.LoginErrorCodeOf(err)
	switch {
	case err == nil || errors.Is(err, provider.ErrUnreachable):
		return ""
	case !ok:
		return connectFailed
	}
	switch code {
	case provider.ErrCodeTokenInvalidated, provider.ErrCodeMissingCookies:
		return "signed_out"
	case provider.ErrCodeRateLimited:
		return "rate_limited"
	case provider.ErrCodeAccountSuspended:
		return "blocked"
	case provider.ErrCodeCheckpoint, provider.ErrCodeChallenge, provider.ErrCodeConsent, provider.ErrCodeReCaptcha, provider.ErrCodeTextCaptcha,
		provider.ErrCodeSilentCaptcha, provider.ErrCodePasswordResetRequired, provider.ErrCodeAccountRecovery:
		return "check_needed"
	}
	return connectFailed
}

func (w *observed) Connect(ctx context.Context) error {
	ctx, end := context.WithCancel(ctx) // until a stop: the connection lives in it
	w.mu.Lock()
	shut, before := w.why != "", w.end
	w.end = end
	w.mu.Unlock()
	if before != nil {
		before() // of the connection before this one
	}
	if shut {
		end()
		return provider.ErrUnreachable
	}
	err := w.Provider.Connect(ctx)
	if why := stopWord(err); why != "" && ctx.Err() == nil {
		w.stop(why)
	}
	if w.closedGate() {
		// The stop came while it connected: what it opened is closed, and nobody is told that it is up.
		w.Provider.Close()
		if err == nil {
			err = provider.ErrUnreachable
		}
	}
	return err
}

// heard shuts the gate when an answer to anything but a connect is one that stops a run: a check, a disabled account,
// signed out or a limit. Anything else, a wrong password among it, is the caller's.
func (w *observed) heard(err error) {
	if _, ok := provider.LoginErrorCodeOf(err); !ok {
		return
	}
	if why := stopWord(err); why != connectFailed && why != "" {
		w.stop(why)
	}
}

func (w *observed) Login(ctx context.Context, in provider.LoginInput) (provider.LoginStep, error) {
	if w.closedGate() {
		return provider.LoginStep{}, provider.ErrLoginCancelled
	}
	if in.Kind != provider.InputWait {
		w.o.say(sight{K: "login"})
	}
	step, err := w.Provider.Login(ctx, in)
	w.heard(err)
	return step, err
}

func (w *observed) Send(ctx context.Context, peer, text string) (provider.SendResult, error) {
	if w.closedGate() {
		return provider.SendResult{}, provider.ErrRejected
	}
	res, err := w.Provider.Send(ctx, peer, text)
	w.heard(err)
	return res, err
}

func (w *observed) Download(ctx context.Context, ref provider.MediaRef) ([]byte, string, error) {
	if w.closedGate() {
		return nil, "", provider.ErrUnreachable
	}
	data, mime, err := w.Provider.Download(ctx, ref)
	w.heard(err)
	return data, mime, err
}

// reader is meta.Provider's request for a page of the inbox or the archive (reading.go).
type reader interface {
	ReadOn(context.Context, provider.Folder) (provider.Reading, error)
}

// readOn asks for one page, unless the gate is shut.
func (w *observed) readOn(ctx context.Context, folder provider.Folder) (provider.Reading, error) {
	r, ok := w.Provider.(reader)
	if !ok || w.closedGate() {
		return provider.Reading{}, provider.ErrUnreachable
	}
	out, err := r.ReadOn(ctx, folder)
	w.heard(err)
	return out, err
}

func (w *observed) look(ev provider.Event) {
	if ev.Thread != nil {
		w.mu.Lock()
		w.folders[ev.Thread.ID] = ev.Thread.Folder
		w.mu.Unlock()
	}
	switch ev.Kind {
	case provider.EventStopped:
		w.stop(string(ev.Stop))
	case provider.EventWait:
		w.stop("rate_limited")
	case provider.EventReconnect:
		w.o.say(sight{K: "reconnect"})
		w.mu.Lock()
		w.asked++
		many := w.asked > mostReconnects
		w.mu.Unlock()
		if many {
			w.stop(connectFailed)
		}
	}
	if ev.Message != nil {
		w.message("push", *ev.Message)
	}
	if ev.Page != nil {
		for _, m := range ev.Page.Messages {
			if m.ThreadID == "" {
				m.ThreadID = ev.Page.ThreadID
			}
			w.message("page", m)
		}
	}
}

func (w *observed) message(kind string, m provider.Message) {
	w.mu.Lock()
	folder := string(w.folders[m.ThreadID])
	w.mu.Unlock()
	if folder == "" {
		folder = "unknown"
	}
	w.o.say(sight{K: kind, Code: w.o.code(m.Content.Text), Bad: m.Undecryptable, Sent: m.SentAt.UnixMilli(), M: w.o.hash(m.ID), R: w.o.hash(m.ThreadID + ":" + m.ID), T: w.o.hash(m.ThreadID), Self: m.FromSelf, Plain: plainID(m.ID), Folder: folder})
}

// plainID: a Lightspeed message's id starts with "mid."; an encrypted one's is a number.
func plainID(id string) bool { return strings.HasPrefix(id, "mid.") }

func (w *observed) Events() <-chan provider.Event { return w.events }

func (w *observed) Close() {
	w.Provider.Close()
	w.mu.Lock()
	then := w.closing
	w.closing = nil
	w.mu.Unlock()
	if then != nil {
		// What was still being committed for the closed connection has ended, refused, before this goes on.
		time.Sleep(settleTime)
		then()
	}
	w.o.say(sight{K: "closed"})
}

const settleTime = 300 * time.Millisecond

// reconnect asks for a new connection in this process, as the provider itself does when it needs one. then runs
// between the two connections.
func (w *observed) reconnect(then func()) {
	w.mu.Lock()
	w.closing = then
	w.mu.Unlock()
	w.events <- provider.Event{Kind: provider.EventReconnect}
}

// SavedLogin implements service.Persister.
func (w *observed) SavedLogin() ([]byte, error) {
	if p, ok := w.Provider.(service.Persister); ok {
		return p.SavedLogin()
	}
	return nil, errors.New("proof: no sign-in to keep")
}

func (w *observed) History() provider.History { return observedHistory{w.Provider.History(), w} }

type observedHistory struct {
	provider.History
	w *observed
}

// badPages is how many history requests may fail one after the other. Then no more are made in this process.
const badPages = 3

func (h observedHistory) asked(err error) {
	h.w.heard(err)
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	if err != nil && !errors.Is(err, provider.ErrNotFound) {
		h.w.badPages++
	} else {
		h.w.badPages = 0
	}
}

func (h observedHistory) closed() bool {
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	return h.w.why != "" || h.w.badPages >= badPages
}

func (h observedHistory) HasBackup(ctx context.Context) error {
	if h.w.closedGate() {
		return provider.ErrUnreachable
	}
	err := h.History.HasBackup(ctx)
	h.w.heard(err)
	return err
}

func (h observedHistory) SubmitPIN(ctx context.Context, pin string) (provider.PINResult, error) {
	if h.w.closedGate() {
		return provider.PINResult{}, provider.ErrUnreachable
	}
	res, err := h.History.SubmitPIN(ctx, pin)
	h.w.heard(err)
	if errors.Is(err, provider.ErrPINRefused) {
		h.w.o.say(sight{K: "pin_refused"})
	}
	return res, err
}

func (h observedHistory) Threads(ctx context.Context) ([]provider.Thread, error) {
	if h.closed() {
		return nil, provider.ErrUnreachable
	}
	list, err := h.History.Threads(ctx)
	h.asked(err)
	return list, err
}

func (h observedHistory) FetchPage(ctx context.Context, req provider.PageRequest) (provider.HistoryPage, error) {
	if h.closed() {
		return provider.HistoryPage{}, provider.ErrUnreachable
	}
	page, err := h.History.FetchPage(ctx, req)
	h.asked(err)
	if err == nil {
		h.w.o.say(sight{K: "bpage"})
	}
	for _, m := range page.Messages {
		m.ThreadID = req.ThreadID
		h.w.message("backup", m)
	}
	return page, err
}

// rowKinds are the vault rows a message passes through.
var rowKinds = []struct{ prefix, word string }{{"s:in:", "in"}, {"s:req:", "req"}, {"s:aside:", "aside"}, {"q:", "q"}, {"d:eb:", "text"}}

// commit tells of the message rows in one commit.
func (o *observer) commit(kind string, puts map[string][]byte) {
	if o == nil {
		return
	}
	for name, value := range puts {
		for _, k := range rowKinds {
			if !strings.HasPrefix(name, k.prefix) {
				continue
			}
			codes := o.codesIn(value)
			// A decrypted text whose shape hides the test text still counts as a refused message; a row the text was taken out of does not.
			if len(codes) == 0 && (kind == "refused" && k.word == "text" && hasText(value) || k.word == "req") {
				codes = []int{0}
			}
			for _, n := range codes {
				o.say(sight{K: kind, Code: n, Row: k.word})
			}
		}
	}
}

func hasText(value []byte) bool {
	var row struct {
		Plaintext []byte `json:"p"`
	}
	return json.Unmarshal(value, &row) == nil && len(row.Plaintext) > 0
}

// codesIn finds the test texts in a row, in whatever shape it keeps them: as text, or as bytes.
func (t *texts) codesIn(value []byte) (out []int) {
	seen := map[int]bool{}
	add := func(s string) {
		for _, m := range t.in.FindAllStringSubmatch(s, -1) {
			if n, _ := strconv.Atoi(m[1]); n > 0 && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			add(v)
			if raw, err := base64.StdEncoding.DecodeString(v); err == nil {
				add(string(raw))
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	var tree any
	if json.Unmarshal(value, &tree) == nil {
		walk(tree)
	}
	return
}

// sights is what the parent keeps of them.
type sights struct {
	mu      sync.Mutex
	from    time.Time // the run's start: what was sent before it is another run's
	pushed  map[string]sight
	backup  map[string]sight
	codes   map[int][]sight
	refused map[int]int // by code; 0 holds those whose text could not be seen
	taken   map[int]int // times a pushed unencrypted message was committed
	held    int         // rows of held requests
	closed  int
	bpages  int
	stopped string // why nothing more is asked of Facebook
	asked   int    // connections the connector itself asked for, in the run ...
	here    int    // ... and in the process that runs now
	refusal int    // times the encrypted connection refused the device
	pinNo   bool   // Facebook refused the PIN's request, with no word of the PIN
	logins  int    // steps of a sign-in that were sent to Facebook
	// Of the process that runs now: the account Meta's inbox page named, that messagix said ConnectedEvent, and that
	// the unencrypted and the encrypted connection are up.
	inbox        string
	connected    bool
	socket, e2ee bool
	downs        int // the unencrypted connection failed, since it was last up
	sockets      int // times it was up, in all
	// A connection is one process, or what comes after one full reconnect in it. seq counts what was seen of messages.
	conn, seq int
	loads     map[int]bool         // connections whose inbox page was loaded
	first     map[string]int       // when a message was seen first
	way       map[string]string    // ... and how it came first: load, pushed or gap
	came      map[int][]sight      // what came with each connection, whichever way
	undecided map[string]time.Time // undecryptable messages Facebook sent, and when
	breaks    int                  // times the encrypted connection was closed
	lives     int                  // times something came on Lightspeed's own push stream
	secrets   int                  // messages that came on the encrypted connection
	downsAll  int                  // times the unencrypted connection failed, in all
	e2ees     int                  // times it was up
	pushes    []pushOf
}

// pushOf is one push of a test text, and which connection it came on.
type pushOf struct{ code, conn, breaks int }

// What ends a run by itself: the connector asking for new connections, or the library failing to open one.
const (
	mostReconnects = 5
	mostDowns      = 6
	mostBreaks     = 20 // of the encrypted connection, in one process
)

func newSights() *sights {
	return &sights{from: time.Now(), pushed: map[string]sight{}, backup: map[string]sight{}, codes: map[int][]sight{}, refused: map[int]int{}, taken: map[int]int{},
		loads: map[int]bool{}, first: map[string]int{}, way: map[string]string{}, came: map[int][]sight{}, undecided: map[string]time.Time{}}
}

// process starts counting for a new one.
func (s *sights) process() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inbox, s.connected, s.socket, s.e2ee, s.downs, s.here = "", false, false, false, 0, 0
	s.conn++
	s.breaks++
}

func (s *sights) add(x sight) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch x.K {
	case "load", "pushed", "gap":
		if s.way[x.M] == "" {
			s.way[x.M] = x.K
		}
		s.seen(x)
		return
	case "push":
		s.pushed[x.M] = x
		if x.Bad {
			s.bad(x)
		}
		s.seen(x)
		if !x.Plain {
			s.secrets++
		}
		if x.Code > 0 {
			s.pushes = append(s.pushes, pushOf{x.Code, s.conn, s.breaks})
		}
	case "backup":
		s.backup[x.M] = x
	case "bpage":
		s.bpages++
		return
	case "refused":
		s.refused[x.Code]++
		return
	case "row":
		if x.Row == "in" {
			s.taken[x.Code]++
		} else if x.Row == "req" {
			s.held++
		}
	case "closed":
		s.closed++
		s.inbox, s.connected, s.socket, s.e2ee = "", false, false, false
		s.conn++
		s.breaks++
		return
	case "stop":
		if s.stopped == "" || s.stopped == connectFailed {
			s.stopped = word(x.Row)
		}
		return
	case "pin_refused":
		s.pinNo = true
		return
	case "e2ee_refused":
		if s.refusal++; s.refusal >= 2 && (s.stopped == "" || s.stopped == connectFailed) {
			s.stopped = "signed_out"
		}
		return
	case "reconnect":
		s.here++
		if s.asked++; s.asked > mostReconnects && s.stopped == "" {
			s.stopped = connectFailed
		}
		return
	case "inbox":
		s.inbox = x.M
		s.loads[s.conn] = true
		return
	case "login":
		s.logins++
		return
	case "live":
		s.lives++
		return
	case "socket", "socket_again":
		s.connected = s.connected || x.K == "socket"
		s.socket, s.downs = true, 0
		s.sockets++
		return
	case "socket_down":
		s.socket = false
		s.downsAll++
		if s.downs++; s.downs > mostDowns && s.stopped == "" {
			s.stopped = connectFailed
		}
		return
	case "e2ee":
		s.e2ee = true
		s.e2ees++
		return
	case "e2ee_down":
		s.e2ee = false
		s.breaks++
		return
	case "page":
		if x.Bad {
			s.bad(x)
		}
		s.seen(x)
	default:
		return
	}
	if x.Code > 0 {
		s.codes[x.Code] = append(s.codes[x.Code], x)
	}
}

// seen notes that a message came with this connection. The caller holds mu.
func (s *sights) seen(x sight) {
	s.seq++
	if s.first[x.M] == 0 {
		s.first[x.M] = s.seq
	}
	s.came[s.conn] = append(s.came[s.conn], x)
}

func (s *sights) bad(x sight) {
	if s.undecided[x.M].IsZero() {
		s.undecided[x.M] = time.Now()
	}
}

// point is where the sights stand when something is asked for.
type point struct{ seq, conn, breaks, e2ees, bad int }

func (s *sights) now() point {
	s.mu.Lock()
	defer s.mu.Unlock()
	return point{s.seq, s.conn, s.breaks, s.e2ees, len(s.undecided)}
}

// link is which connections there are. It is the same at two moments only when neither was closed, lost or opened in between.
type link struct{ conn, sockets, downs, e2ees, breaks int }

// link answers the connections, whether both are up, and what came on each so far.
func (s *sights) link() (l link, up bool, lives, secrets int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return link{s.conn, s.sockets, s.downsAll, s.e2ees, s.breaks}, s.connected && s.socket && s.e2ee, s.lives, s.secrets
}

// again says whether an encrypted text was pushed on an encrypted connection that was opened after p.
func (s *sights) again(code int, p point) (pushed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.pushes {
		pushed = pushed || x.code == code && x.breaks > p.breaks && s.e2ees > p.e2ees
	}
	return
}

// wayBack is how an unencrypted text came that was refused at p: sent_again only when nothing of its chat that was
// known at p came with it on that connection, and recovered_by_load otherwise. It is "" when it did not come on a
// connection that was opened, and whose inbox page was loaded, after p.
func (s *sights) wayBack(code int, p point) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := p.conn + 1; conn <= s.conn; conn++ {
		list := s.came[conn]
		at := slices.IndexFunc(list, func(x sight) bool { return x.Code == code })
		if at < 0 {
			continue
		}
		if !s.loads[conn] {
			return ""
		}
		for _, x := range list {
			if x.K == "load" && x.M == list[at].M {
				return recoveredByLoad // the inbox page has that very text
			}
			if x.T == list[at].T && x.M != list[at].M && s.first[x.M] <= p.seq {
				return recoveredByLoad
			}
		}
		return sentAgain
	}
	return ""
}

// The three results of part f.
const (
	sentAgain       = "sent_again"
	recoveredByLoad = "recovered_by_load"
	missing         = "missing"
)

// ways counts, of the texts that came, how each came first.
func (s *sights) ways(from, to int, came func(int) bool) (load, push, gap int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := from; n <= to; n++ {
		if !came(n) {
			continue
		}
		for _, x := range s.codes[n] {
			switch s.way[x.M] {
			case "load":
				load++
			case "pushed":
				push++
			case "gap":
				gap++
			default:
				continue
			}
			break
		}
	}
	return
}

// readable counts what the backup gave, and what of it could not be read.
func (s *sights) readable() (good, bad int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.backup {
		if x.Bad {
			bad++
		} else {
			good++
		}
	}
	return
}

func (s *sights) get(f func(*sights)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

// same compares the ids of what was pushed with those of the backup, each way.
func (s *sights) same() (out SameIDs) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, b := range s.backup {
		p, ok := s.pushed[id]
		switch {
		case !ok:
		case p.R != b.R:
			out.OtherThread++
		case b.Self:
			out.Sent++
		default:
			out.Received++
		}
	}
	// A test text that is in both, and under one id in neither: the ids differ.
	for _, list := range s.codes {
		pushed, found := map[string]bool{}, map[string]bool{}
		self := false
		for _, x := range list {
			switch {
			case x.K == "push" && !x.Plain:
				pushed[x.M], self = true, x.Self
			case x.K == "backup" && !time.UnixMilli(x.Sent).Before(s.from.Add(-slack)):
				found[x.M] = true
			}
		}
		if len(pushed) == 0 || len(found) == 0 {
			continue
		}
		match := false
		for id := range pushed {
			match = match || found[id]
		}
		if !match && self {
			out.SentDiffers++
		} else if !match {
			out.ReceivedDiffers++
		}
	}
	return
}

// seen lists, in order and once each, how a test text was seen.
func (s *sights) how(code int, from int) (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	has := map[string]bool{}
	for i, x := range s.codes[code] {
		if h := x.how(); i >= from && !has[h] {
			has[h] = true
			out = append(out, h)
		}
	}
	return
}

func (s *sights) count(code int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.codes[code])
}
