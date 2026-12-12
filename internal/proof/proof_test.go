package proof

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

// Canaries: none of these may appear in a report, on the screen or in a file.
const (
	cUser, cPass, cCode, cPIN = "canary.user@example.test", "canary-password", "918273", "645342"
	cName, cText, cCookie     = "Canary Carla", "canary text of a message", "canary-cookie-value"
	cSelf, cPeer, cOld        = "100000000000077", "200000000000088", "canary old text"
	cStranger, cStranger2     = "300000000000099", "300000000000111"
)

const markersVar = "JUSTBLOOM_S2_TEST_MARKERS"

// TestMain makes this test binary the proof's child too: a real process with the real service over a fake Facebook.
func TestMain(m *testing.M) {
	if dir := os.Getenv(markersVar); dir != "" {
		err := Child(os.Stdin, os.Stdout, func(_ context.Context, rows map[string][]byte, _ service.Vault, _ *logx.Logger) (provider.Provider, error) {
			return newFacebook(dir, rows), nil
		})
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// meta is one thing Facebook has for the account. It lives in a file, as Facebook outlives the connector: an event
// stays until it is acknowledged, and is sent again at every connect. Folders: queue (to push) and backup.
type metaEvent struct {
	Op     string // text, photo, voice, edit, unsend, sent, stop
	ID     string
	Thread string
	Text   string
	Self   bool
	Target string
	Timer  time.Duration
	Once   bool
	Media  string
	Folder provider.Folder
	At     time.Time
}

var metaSeq atomic.Int64

// put hands Facebook something. What is written beside it is renamed, so it is never read half.
func put(dir, box string, e metaEvent) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	raw, _ := json.Marshal(e)
	name := filepath.Join(dir, box, fmt.Sprintf("%020d-%06d", time.Now().UnixNano(), metaSeq.Add(1)))
	_ = os.MkdirAll(filepath.Join(dir, box), 0o700)
	_ = os.WriteFile(name+".tmp", raw, 0o600)
	_ = os.Rename(name+".tmp", name)
}

func list(dir, box string) (names []string) {
	entries, _ := os.ReadDir(filepath.Join(dir, box))
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".tmp") {
			names = append(names, e.Name())
		}
	}
	return
}

func load(dir, box, name string) (e metaEvent, ok bool) {
	raw, err := os.ReadFile(filepath.Join(dir, box, name))
	return e, err == nil && json.Unmarshal(raw, &e) == nil
}

func faulty(dir, what string) bool {
	_, err := os.Stat(filepath.Join(dir, "fault-"+what))
	return err == nil
}

type facebook struct {
	*fake.Fake
	dir   string
	rows  map[string][]byte
	conns atomic.Int64
	seen  atomic.Pointer[func(string, string)]
}

// ReadOn is meta.Provider's: the archive's place is known once a chat is in it.
func (f *facebook) ReadOn(_ context.Context, folder provider.Folder) (provider.Reading, error) {
	archive := folder == provider.FolderArchive
	switch {
	case archive && faulty(f.dir, "noarchive"):
		return provider.Reading{NoPlace: true}, nil
	case !archive && faulty(f.dir, "nofurther"):
		return provider.Reading{NoMore: true}, nil
	}
	put(f.dir, "pages", metaEvent{})
	switch {
	case faulty(f.dir, "unanswered"):
		return provider.Reading{Asked: true}, provider.ErrUnreachable
	case faulty(f.dir, "failedtask"):
		return provider.Reading{Asked: true, Failed: true}, nil
	case faulty(f.dir, "readlimit"):
		return provider.Reading{Asked: true}, &provider.LoginError{Code: provider.ErrCodeRateLimited}
	case !archive && faulty(f.dir, "norangeyet") && len(list(f.dir, "pages")) < 2:
		return provider.Reading{Asked: true, Answered: true, First: true, Range: true, Chats: 1}, nil
	}
	return provider.Reading{Asked: true, Answered: true, Range: !faulty(f.dir, "norange"), Chats: 1}, nil
}

// OnSeen is meta.Provider's.
func (f *facebook) OnSeen(h func(string, string)) { f.seen.Store(&h) }

func (f *facebook) tell(what, id string) {
	if h := f.seen.Load(); h != nil {
		(*h)(what, id)
	}
}

func (*facebook) SavedLogin() ([]byte, error) { return []byte(`{"cookie":"` + cCookie + `"}`), nil }

func (f *facebook) Connect(ctx context.Context) error {
	put(f.dir, "connects", metaEvent{})
	restored := len(f.rows["s:account"]) > 0
	for fault, code := range map[string]provider.LoginErrorCode{"ratelimited": provider.ErrCodeRateLimited, "suspended": provider.ErrCodeAccountSuspended, "inbox": provider.ErrCodeInboxLoadFailed} {
		if restored && faulty(f.dir, fault) {
			return &provider.LoginError{Code: code}
		}
	}
	if restored && faulty(f.dir, "connect") {
		return provider.ErrUnreachable
	}
	if faulty(f.dir, "firstconnect") {
		return &provider.LoginError{Code: provider.ErrCodeCheckpoint}
	}
	err := f.Fake.Connect(ctx)
	id := cSelf
	if restored && faulty(f.dir, "otheruser") {
		id = cPeer
	}
	if !faulty(f.dir, "noinbox") || !restored {
		f.tell("inbox", id)
	}
	switch {
	case !restored || !faulty(f.dir, "nosocket") && !faulty(f.dir, "reconnectedonly"):
		f.tell("socket", "")
	case faulty(f.dir, "reconnectedonly"):
		f.tell("socket_again", "")
	}
	if todo := list(f.dir, "todo401"); len(todo) > 0 && restored {
		// The encrypted connection does not take the device: the adapter tells it, and asks for one full reconnect.
		_ = os.Remove(filepath.Join(f.dir, "todo401", todo[0]))
		put(f.dir, "out", metaEvent{})
		f.tell("e2ee_refused", "")
		f.Push(provider.Event{Kind: provider.EventReconnect})
	} else if !restored || !faulty(f.dir, "noe2ee") {
		f.tell("e2ee", "")
	}
	f.conns.Add(1)
	return err
}

func (f *facebook) Login(ctx context.Context, in provider.LoginInput) (provider.LoginStep, error) {
	put(f.dir, "logins", metaEvent{})
	return f.Fake.Login(ctx, in)
}

// History reads the backup's folder each time, as it grows.
func (f *facebook) History() provider.History { return backup{f.Fake.Secure(), f} }

type backup struct {
	*fake.SecureHistory
	f *facebook
}

func (b backup) Threads(context.Context) ([]provider.Thread, error) {
	return []provider.Thread{fake.DirectThread(cPeer, cPeer, cName)}, nil
}

func (b backup) FetchPage(_ context.Context, req provider.PageRequest) (provider.HistoryPage, error) {
	put(b.f.dir, "fetches", metaEvent{})
	if faulty(b.f.dir, "fetchfails") {
		return provider.HistoryPage{}, errors.New("not now")
	}
	time.Sleep(200 * time.Millisecond) // long enough to be measured, on a loaded machine too
	for end := time.Now().Add(10 * time.Second); faulty(b.f.dir, "slowbackup") && len(list(b.f.dir, "backup")) < 3 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond) // the text that will be refused is in it when it is read
	}
	page := provider.HistoryPage{ThreadID: req.ThreadID, Done: true}
	for _, name := range list(b.f.dir, "backup") {
		if e, ok := load(b.f.dir, "backup", name); ok {
			m := b.f.message(e)
			m.Undecryptable = faulty(b.f.dir, "badbackup")
			page.Messages = append(page.Messages, m)
		}
	}
	return page, nil
}

func (f *facebook) message(e metaEvent) provider.Message {
	m := provider.Message{ThreadID: e.Thread, ID: e.ID, FromSelf: e.Self, SentAt: e.At, Content: fake.Text(e.Text), ViewOnce: e.Once, Timer: e.Timer}
	m.Undecryptable = e.Op == "bad"
	switch e.Op {
	case "photo":
		m.Content = provider.Content{Kind: provider.ContentPhoto}
	case "voice":
		m.Content = fake.Voice(e.Media, 28, map[string]string{"v.in": "audio/mp4", "v.out": "audio/ogg; codecs=opus"}[e.Media])
	}
	return m
}

var mp4File = append([]byte("\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00"), []byte("....mp4a....")...)

func newFacebook(dir string, rows map[string][]byte) *facebook {
	f := &facebook{Fake: fake.New(fake.NewClock(time.Now())), dir: dir, rows: rows}
	if faulty(dir, "ignoreterm") {
		signal.Ignore(syscall.SIGTERM)
	}
	f.SetLogout(false, nil)
	done := fake.Done(cSelf, cName)
	if len(list(dir, "approve")) > 0 && faulty(dir, "secondother") {
		done = fake.Done(cStranger, cName)
	}
	switch {
	case faulty(dir, "othercode"):
		f.ScriptLogin(fake.PasswordStep(), fake.CodeStep(provider.CodeOther, false), done)
	case len(list(dir, "approve")) > 0:
		f.ScriptLogin(fake.PasswordStep(), fake.ChooseStep(provider.MethodApp, provider.MethodApprove), fake.ApprovalStep(true), done)
	default:
		f.ScriptLogin(fake.PasswordStep(), fake.ChooseStep(provider.MethodApp, provider.MethodApprove), fake.CodeStep(provider.CodeApp, true), done)
	}
	f.Secure().SetBackup(true)
	f.Secure().ScriptPIN(fake.WrongPIN(9), fake.RightPIN())
	f.AddMedia("v.in", mp4File, "audio/mp4")
	f.AddMedia("v.out", append([]byte("OggS"), []byte("....OpusHead....")...), "audio/ogg; codecs=opus")
	go f.serve()
	return f
}

// serve pushes what is in the queue, in order, and again whatever was not acknowledged: an encrypted message soon, an
// unencrypted one only on the next connection.
func (f *facebook) serve() {
	var mu sync.Mutex
	pushed := map[string]int64{} // the connection it was pushed on; -1: free to push again
	told := map[string]provider.Folder{}
	first, loaded := true, int64(0)
	for {
		time.Sleep(3 * time.Millisecond)
		conn := f.conns.Load()
		if conn == 0 {
			continue
		}
		if first {
			first = false
			f.PushThread(fake.DirectThread(cPeer, cPeer, cName))
		}
		if conn != loaded && faulty(f.dir, "snapshot") {
			// The inbox page of a new connection: the last texts of the unencrypted chat, confirmed or not.
			for _, name := range list(f.dir, "sent") {
				if e, ok := load(f.dir, "sent", name); ok && plainID(e.ID) {
					m := f.message(e)
					f.PushMessage(m)
				}
			}
		}
		loaded = conn
		for _, name := range list(f.dir, "queue") {
			mu.Lock()
			at, was := pushed[name]
			mu.Unlock()
			if was && (at == conn || at == -2) {
				continue
			}
			e, ok := load(f.dir, "queue", name)
			if !ok {
				continue
			}
			mu.Lock()
			pushed[name] = -2 // on its way
			mu.Unlock()
			if e.Folder != "" && told[e.Thread] != e.Folder {
				told[e.Thread] = e.Folder
				t := fake.DirectThread(e.Thread, e.Thread, cName)
				t.Folder = e.Folder
				f.PushThread(t)
			}
			ev := provider.Event{Ack: func(ok bool) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case ok:
					_ = os.Remove(filepath.Join(f.dir, "queue", name))
				case e.Op == "text" && !plainID(e.ID) && faulty(f.dir, "retry"):
					// What came back could not be decrypted, and the sender's phone sent it again.
					_ = os.Remove(filepath.Join(f.dir, "queue", name))
					put(f.dir, "queue", metaEvent{Op: "bad", ID: e.ID + "1", Thread: e.Thread, At: e.At})
					put(f.dir, "queue", metaEvent{Op: "resent", ID: e.ID, Thread: e.Thread, At: e.At, Text: e.Text})
				case faulty(f.dir, "forget"):
					_ = os.Remove(filepath.Join(f.dir, "queue", name)) // Facebook never sends it again
				case plainID(e.ID):
					pushed[name] = conn
				default:
					// The connector opens a new encrypted connection a while after a refusal, and Facebook sends it again there.
					time.AfterFunc(60*time.Millisecond, func() {
						if !faulty(f.dir, "sameconnection") {
							f.tell("e2ee_down", "")
							f.tell("e2ee", "")
							put(f.dir, "e2eeups", metaEvent{})
						}
						mu.Lock()
						pushed[name] = -1
						mu.Unlock()
					})
				}
			}}
			f.way(e)
			if plainID(e.ID) || plainID(e.Target) {
				f.tell("live", "") // Lightspeed's own push stream
			}
			switch e.Op {
			case "edit":
				ev.Kind, ev.Edit = provider.EventEdit, &provider.Edit{ThreadID: e.Thread, MessageID: e.Target, Text: e.Text, TargetKind: provider.ContentText}
			case "unsend":
				ev.Kind, ev.Unsend = provider.EventUnsend, &provider.Unsend{ThreadID: e.Thread, MessageIDs: []string{e.Target}}
			case "script":
				// The answer to the next send from here.
				f.ScriptSend(fake.SendReply{Result: provider.SendResult{ThreadID: e.Thread, MessageID: e.ID, Final: e.Target == ""}})
				if e.Target != "" {
					f.PushSent(e.Thread, e.ID, e.Target)
				}
				ev.Ack(true)
				continue
			case "stop":
				ev.Kind, ev.Stop = provider.EventStopped, provider.StopCheckNeeded
			case "lost":
				ev.Kind = provider.EventLost
			case "down":
				f.tell("socket_down", "")
				ev.Ack(true)
				continue
			case "limit":
				f.tell("stopped", "rate_limited")
				ev.Ack(true)
				continue
			case "ban":
				f.tell("e2ee_ban", "")
				ev.Ack(true)
				continue
			case "flap":
				f.tell("socket_down", "")
				f.tell("socket_again", "")
				ev.Ack(true)
				continue
			case "e2eebreak":
				f.tell("e2ee_down", "")
				f.tell("e2ee", "")
				ev.Ack(true)
				continue
			case "bump":
				f.tell("live", "")
				ev.Ack(true)
				continue
			case "reconnect":
				ev.Kind = provider.EventReconnect
			case "page":
				ev.Kind, ev.Page = provider.EventHistoryPage, &provider.HistoryPage{ThreadID: e.Thread, Messages: []provider.Message{f.message(e)}}
			default:
				m := f.message(e)
				ev.Kind, ev.Message = provider.EventMessage, &m
			}
			f.Push(ev)
		}
	}
}

// way tells, as internal/meta does, how a text of the long stretch comes: the inbox page has the newest ones, and the
// rest is fetched for the gap.
func (f *facebook) way(e metaEvent) {
	n := 0
	if _, number, ok := strings.Cut(e.Text, " "); ok && plainID(e.ID) {
		n, _ = strconv.Atoi(number)
	}
	if n <= stretchBase {
		return
	}
	last := 33
	if n > stretchBase+33+63 {
		last = 33 + 63 + 123
	} else if n > stretchBase+33 {
		last = 33 + 63
	}
	what := "load"
	if last-(n-stretchBase) >= 20 && !faulty(f.dir, "loadsall") && !(faulty(f.dir, "loads30") && last == 33) {
		what = "gap"
	} else if n%5 == 0 {
		what = "pushed"
	}
	if !faulty(f.dir, "noway") {
		f.tell(what, e.Thread+":"+e.ID)
	}
}

// owner answers the proof's questions as a person would, and does on "Facebook" what it asks for.
type owner struct {
	t        *testing.T
	markers  string
	mu       sync.Mutex
	screen   strings.Builder
	on       func(text string) (answer string, taken bool) // before each answer
	first    string
	pins     int
	ids      map[string]string // a test text's message id
	last     string            // the last text sent by the other account
	request  int
	asked    map[int]string // the text of each message request
	word     string         // this run's
	again    bool           // the second sign-in
	stopped  chan struct{}
	sent     [2]int
	doing    string // the last thing he was asked to do
	times    int    // how often that had not come
	counting sync.Mutex
	over     chan struct{} // the test ended: nothing is done any more
	busy     sync.WaitGroup
}

// later does something in a while, unless the test ended.
func (o *owner) later(d time.Duration, f func()) {
	o.busy.Add(1)
	go func() {
		defer o.busy.Done()
		select {
		case <-o.over:
		case <-time.After(d):
			f()
		}
	}()
}

func (o *owner) Say(text string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.screen.WriteString(text + "\n")
	if strings.HasPrefix(text, "Done.") && o.stopped != nil {
		close(o.stopped)
		o.stopped = nil
	}
	if strings.HasPrefix(text, "Off for ") && o.stopped != nil {
		o.later(20*time.Millisecond, o.number) // two numbers in each chat, as he is asked
		o.later(40*time.Millisecond, o.number)
	}
	if text == "Accept it now." {
		n := o.request // asked and answered one after the other
		o.later(20*time.Millisecond, func() { o.accept(n) })
	}
}

func (o *owner) fault(what string) {
	_ = os.WriteFile(filepath.Join(o.markers, "fault-"+what), nil, 0o600)
}

// text sends one, in an encrypted chat or not, to the tested account or from its phone.
func (o *owner) text(body string, plain, self bool, timer time.Duration) {
	id := strconv.FormatInt(7000000000+metaSeq.Add(1), 10) // an encrypted message's id is a number
	if plain {
		id = "mid.$c" + id
	}
	o.ids[body], o.last = id, body
	e := metaEvent{Op: "text", ID: id, Thread: cPeer, Text: body, Self: self, Timer: timer}
	put(o.markers, "queue", e)
	put(o.markers, "sent", e)
	if plain {
		return
	}
	if faulty(o.markers, "otherid") {
		e.ID += "9"
	}
	put(o.markers, "backup", e)
}

func (o *owner) accept(n int) {
	if n == 0 || faulty(o.markers, "early") {
		return
	}
	thread, id := cStranger, "8000000001"
	if n == 2 {
		thread, id = cStranger2, "mid.$c8000000002"
	}
	if faulty(o.markers, "lostrequest") {
		return
	}
	if faulty(o.markers, "laterequest") {
		for start := len(list(o.markers, "connects")); len(list(o.markers, "connects")) == start; {
			select {
			case <-o.over:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	put(o.markers, "queue", metaEvent{Op: "text", ID: id, Thread: thread, Text: o.asked[n], Folder: provider.FolderInbox})
}

func (o *owner) Secret(text string) (string, error) { return o.Ask(text) }

// suppressed are the things that a fault keeps from coming, by what he was asked to do.
var suppressed = map[string]string{"noedit": "so that it reads", "nounsend": "unsend that", "unmapped": "the message that was sent from here", "lostrequest": "Press Enter FIRST", "laterequest": "Press Enter FIRST",
	"gapmissing": "The connector is off now", "ownphone": "The connector is off now", "nothing": "end this text", "plainphoto": "viewed once"}

// still says whether a thing that has not come yet is waited for: longer on a loaded machine, and not at all when it
// cannot come.
func (o *owner) still() string {
	for fault, what := range suppressed {
		if faulty(o.markers, fault) && strings.Contains(o.doing, what) || faulty(o.markers, "nounsendsent") && strings.Contains(o.doing, "unsend that") && strings.Contains(o.doing, "own phone") {
			return "none"
		}
	}
	if o.times++; o.times > 60 {
		return "none"
	}
	return "again"
}

var askedText = regexp.MustCompile(`\b[a-z][0-9][a-z] [0-9]{1,4}\b`)

func (o *owner) Ask(text string) (string, error) {
	o.Say(text)
	if !strings.Contains(text, "It did not come.") {
		o.doing, o.times = text, 0
	}
	if o.on != nil {
		if a, taken := o.on(text); taken {
			return a, nil
		}
	}
	has := func(s string) bool { return strings.Contains(text, s) }
	codes := askedText.FindAllString(text, -1)
	if len(codes) > 0 {
		o.word = codes[0][:3]
	}
	plain := has("in a chat that is not end-to-end encrypted")
	yes := map[bool]string{true: "yes", false: "no"}
	switch {
	case has("START"):
		return o.first, nil
	case has("NOT end-to-end encrypted"):
		return yes[!faulty(o.markers, "noplain")], nil
	case has("Email or username"):
		return cUser, nil
	case has("type TEST"):
		return yes2(faulty(o.markers, "wrongaccount"), "yes", "TEST"), nil
	case has("type ACCEPT"):
		return yes2(faulty(o.markers, "norisk"), "no", "ACCEPT"), nil
	case has("It did not come"):
		return o.still(), nil
	case has("stop + Enter to end here"):
		return "stop", nil
	case has("Password (not shown"):
		return cPass, nil
	case has("How to confirm"):
		if o.again {
			return "approve", nil
		}
		return "app", nil
	case has("security code (not shown"):
		return cCode, nil
	case has("6-digit PIN"):
		o.pins++
		if o.pins == 1 {
			return "111111", nil
		}
		return cPIN, nil
	case has("Message request"):
		if has("Press Enter FIRST") {
			return "", nil
		}
		o.request++
		o.asked[o.request] = codes[0]
		if faulty(o.markers, "norequest") || o.request == 2 && faulty(o.markers, "noplain") {
			o.request = 0
			return "skip", nil
		}
		if faulty(o.markers, "early") {
			id, thread := strconv.Itoa(o.request), []string{cStranger, cStranger2}[o.request-1]
			o.later(60*time.Millisecond, func() {
				put(o.markers, "queue", metaEvent{Op: "text", ID: "80000000" + id, Thread: thread, Text: codes[0], Folder: map[bool]provider.Folder{true: provider.FolderInbox, false: provider.FolderRequests}[faulty(o.markers, "straight")]})
			})
		}
	case has("does Messenger say Delivered"):
		return "no", nil
	case has("did a Seen mark"):
		return yes[faulty(o.markers, "seen")], nil
	case has("typing dots"):
		return yes[faulty(o.markers, "typing")], nil
	case has("Was the tested account shown as active"), has("still shown as active now"):
		return yes[faulty(o.markers, "active") && !has("still")], nil
	case has("were Messenger and Facebook closed"):
		return yes[!faulty(o.markers, "open")], nil
	case has("show the tested account as active?"):
		return yes[!faulty(o.markers, "nocontrol")], nil
	case has("did the Seen mark appear under"):
		return yes[!faulty(o.markers, "noseencontrol")], nil
	case has("show that it was typing?"):
		return yes[!faulty(o.markers, "notypingcontrol")], nil
	case has("leave them there for half a minute"):
		return yes2(faulty(o.markers, "skipcontrol"), "skip", ""), nil
	case has("was it once not end-to-end encrypted"):
		return yes[!faulty(o.markers, "neveropen")], nil
	case has("an archived chat on the tested account"):
		return yes[!faulty(o.markers, "noarchivedchat")], nil
	case has("archive or mute one of the chats under test"):
		if faulty(o.markers, "nobump") {
			return "skip", nil
		}
		put(o.markers, "queue", metaEvent{Op: "bump"})
	case has("asked for a page of the archive"):
		return yes2(faulty(o.markers, "skippages"), "skip", ""), nil
	case has("The connector is off now"):
		if faulty(o.markers, "skipstretch") {
			return "skip", nil
		}
		o.numbered(codes[0], codes[2])
	case has("takes nothing"):
		if faulty(o.markers, "late") {
			body := codes[0]
			o.later(2500*time.Millisecond, func() { o.text(body, plain, false, 0) })
		} else if faulty(o.markers, "somebodyelse") {
			put(o.markers, "queue", metaEvent{Op: "text", ID: map[bool]string{true: "mid.$c", false: ""}[plain] + "9" + codes[0][4:], Thread: cStranger, Text: codes[0], Folder: provider.FolderInbox})
		} else {
			o.text(codes[0], plain, false, 0)
		}
	case has("Press Enter to begin"):
		if faulty(o.markers, "fewnumbers") {
			o.text(o.word+" 1001", false, false, 0)
			o.text(o.word+" "+yes2(faulty(o.markers, "slip"), "1801", "1003"), false, false, 0) // 1002 was lost, and the owner forgot that he sent three
			break
		}
		o.mu.Lock()
		o.stopped = make(chan struct{})
		stop := o.stopped
		o.mu.Unlock()
		o.later(0, func() { o.numbers(stop) })
	case has("is it there, and shown as sent"):
		return yes2(faulty(o.markers, "typo"), "not sent", "sent"), nil
	case has("came too, and is higher") && faulty(o.markers, "slip"):
		return "slip", nil
	case has("came too, and is higher") && faulty(o.markers, "fewnumbers"):
		return "1003", nil
	case has("number of the last text"), has("higher than any that came"), has("came too, and is higher"):
		if faulty(o.markers, "fewnumbers") {
			return yes2(plain, "0", "1001"), nil
		}
		time.Sleep(20 * time.Millisecond)
		o.mu.Lock()
		defer o.mu.Unlock()
		// Which chat the question is about: the second one does not say it in those words.
		if plain || strings.Contains(text, o.word+" 2") || strings.Contains(text, "(2") {
			return strconv.Itoa(2000 + o.sent[1]), nil
		}
		return strconv.Itoa(1000 + o.sent[0]), nil
	case has("send the tested account a voice"):
		put(o.markers, "queue", metaEvent{Op: "voice", Media: "v.in", ID: "71", Thread: cPeer})
	case has("send your other account a voice"):
		put(o.markers, "queue", metaEvent{Op: "voice", Media: "v.out", ID: "72", Thread: cPeer, Self: true})
	case has("Turn on disappearing"):
		timer := 24 * time.Hour
		if faulty(o.markers, "stays") {
			timer = 0
		}
		o.text(codes[0], false, false, timer)
	case has("send this text"):
		if faulty(o.markers, "nothing") {
			return "", nil
		}
		if faulty(o.markers, "wrongside") && has("own phone") {
			_ = os.Remove(filepath.Join(o.markers, "fault-wrongside"))
			text = ""
		}
		if faulty(o.markers, "wrongchat") {
			_ = os.Remove(filepath.Join(o.markers, "fault-wrongchat"))
			plain = !plain
		}
		o.text(codes[0], plain, strings.Contains(text, "own phone"), 0)
	case has("to answer it from here"), has("one more text from here"):
		// The fake answers what the next send becomes; an unencrypted one gets its final id later.
		e := metaEvent{Op: "script", ID: "9001", Thread: cPeer}
		if strings.HasPrefix(o.ids[o.last], "mid.") {
			e.ID, e.Target = "4455", "mid.$cfinal"
		} else if has("one more") {
			e.ID = "9002"
			put(o.markers, "backup", metaEvent{Op: "text", ID: "9002", Thread: cPeer, Text: cText, Self: true})
		}
		put(o.markers, "queue", e)
		time.Sleep(150 * time.Millisecond)
	case has("the message that was sent from here"):
		target := "9001"
		if plain {
			target = "mid.$cfinal"
		}
		if !faulty(o.markers, "unmapped") {
			put(o.markers, "queue", metaEvent{Op: "unsend", Thread: cPeer, Target: target})
		}
	case has("Did it arrive"):
		return yes[!faulty(o.markers, "undelivered")], nil
	case has("so that it reads"):
		if !faulty(o.markers, "noedit") {
			put(o.markers, "queue", metaEvent{Op: "edit", Thread: cPeer, Target: o.ids[codes[0]], Text: codes[1]})
		}
	case has("unsend that"):
		if !faulty(o.markers, "nounsend") && !(faulty(o.markers, "nounsendsent") && has("own phone")) {
			put(o.markers, "queue", metaEvent{Op: "unsend", Thread: cPeer, Target: o.ids[o.last]})
		}
	case has("FOR YOU only"):
		if faulty(o.markers, "deletes") {
			put(o.markers, "queue", metaEvent{Op: "unsend", Thread: cPeer, Target: o.ids[codes[0]]})
		}
	case has("viewed once"):
		put(o.markers, "queue", metaEvent{Op: "photo", ID: "73", Thread: cPeer, Once: !faulty(o.markers, "plainphoto")})
	case has("is there a sign-in of today"):
		return yes2(faulty(o.markers, "unlisted"), "no", yes2(faulty(o.markers, "listedelsewhere"), "elsewhere", "there")), nil
	case has("What tells it from"):
		return yes2(faulty(o.markers, "nothingtells"), "nothing", "device"), nil
	case has("One more sign-in"):
		o.again = true
		put(o.markers, "approve", metaEvent{})
		return "SIGNIN", nil
	}
	return "", nil
}

// numbered sends the texts of the long stretch, in the unencrypted chat.
func (o *owner) numbered(first, last string) {
	number := func(s string) (n int) { n, _ = strconv.Atoi(s[4:]); return }
	for n := number(first); n <= number(last); n++ {
		if n == number(first)+3 && faulty(o.markers, "gapmissing") {
			continue
		}
		body := fmt.Sprintf("%s %d", o.word, n)
		if n == number(last) && faulty(o.markers, "sentlate") {
			o.later(time.Second, func() { put(o.markers, "queue", metaEvent{Op: "text", ID: "mid.$clate", Thread: cPeer, Text: body}) })
			continue
		}
		o.text(body, true, n == number(last) && faulty(o.markers, "ownphone"), 0)
	}
}

// numbers sends 1, 2, 3... in both kinds of chat until it is told to stop.
func yes2(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

func (o *owner) numbers(stop <-chan struct{}) {
	for {
		// No faster than this machine takes them.
		if len(list(o.markers, "queue")) < 8 {
			o.number()
		}
		select {
		case <-stop:
			return
		case <-o.over:
			return
		case <-time.After(40 * time.Millisecond):
		}
	}
}

// number sends the next one in each kind of chat, and never more than a kind of chat has numbers for.
func (o *owner) number() {
	o.counting.Lock()
	defer o.counting.Unlock()
	for k := range 2 {
		if k == 1 && faulty(o.markers, "noplain") {
			continue
		}
		o.mu.Lock()
		if o.sent[k] >= restartBase-2 {
			o.mu.Unlock()
			continue
		}
		o.sent[k]++
		n := o.sent[k]
		o.mu.Unlock()
		e := metaEvent{Op: "text", ID: fmt.Sprintf("76%d", n), Thread: cPeer, Text: fmt.Sprintf("%s %d", o.word, 1000*(k+1)+n)}
		if k == 1 {
			e.ID = "mid.$c" + e.ID
		}
		if n == 1 && faulty(o.markers, "missing") {
			continue
		}
		put(o.markers, "queue", e)
	}
}

func start(t *testing.T) (*owner, Options, string) {
	t.Helper()
	// Not t.TempDir: a question that was open when the run ended may still put something there, and that is no failure.
	markers, err := os.MkdirTemp("", "s2-markers-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for end := time.Now().Add(5 * time.Second); os.RemoveAll(markers) != nil && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		}
	})
	o := &owner{t: t, markers: markers, first: StartWord, ids: map[string]string{}, asked: map[int]string{}, over: make(chan struct{})}
	t.Cleanup(func() { // before the folder goes
		close(o.over)
		o.busy.Wait()
	})
	put(o.markers, "backup", metaEvent{Op: "text", ID: "old.1", Thread: cPeer, Text: cOld, At: time.Now().Add(-49 * time.Hour)})
	temp := t.TempDir()
	return o, Options{Console: o, TempDir: temp, Restores: 20, GapMin: time.Millisecond, GapMax: 40 * time.Millisecond, WaitFor: 20 * time.Second, asks: 500 * time.Millisecond, IdleFor: 1200 * time.Millisecond, Poll: 10 * time.Millisecond, RefuseFor: 1200 * time.Millisecond,
		HoldFor: 100 * time.Millisecond, WatchFor: 100 * time.Millisecond, LingerFor: 50 * time.Millisecond, SyncStops: 5, SyncAfter: 100 * time.Millisecond, DownFor: 250 * time.Millisecond, Heartbeat: 60 * time.Millisecond, Reconnect: 50 * time.Millisecond, ImportStall: 3 * time.Second, ImportMax: 10 * time.Second, TermFor: 5 * time.Second,
		Command: func() *exec.Cmd {
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), markersVar+"="+o.markers)
			return cmd
		}}, temp
}

func find(t *testing.T, r *Report, id string) Check {
	t.Helper()
	r.judge()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no part %s", id)
	return Check{}
}

// clean looks for anything that must not be in what a run leaves.
func clean(t *testing.T, where, text string) {
	t.Helper()
	for _, c := range []string{cUser, cPass, cCode, cPIN, cName, cText, cCookie, cSelf, cPeer, cStranger, cStranger2, cOld, "mid.", "111111", "Canary", "canary"} {
		if strings.Contains(text, c) {
			t.Fatalf("%s holds %q", where, c)
		}
	}
}

// Criterion 27, against a fake Facebook: the whole proof, with real processes, real SIGKILLs and the real service.
func TestTheWholeProof(t *testing.T) {
	t.Parallel()
	o, opts, temp := start(t)
	opts.WaitFor = 20 * time.Second // nothing is waited for in vain, and the disk may be slow
	saved := 0
	opts.Save = func(r *Report) {
		saved++
		clean(t, "a saved report", string(r.JSON())+string(r.Text()))
	}
	r, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	out := string(r.JSON())
	bad := func(what string) {
		t.Helper()
		t.Fatalf("%s\n%s\n%s", what, r.Summary(), out)
	}
	// This build holds message requests (step 2), so the whole proof passes: the second run of criterion 27.
	if r.ReadsRequests {
		bad("this build holds requests")
	}
	for _, c := range r.Checks {
		if c.Verdict != Pass {
			bad(c.ID)
		}
	}
	if r.Result != "pass" || len(r.CannotDetermine) < 10 || saved < 5 {
		bad("the result")
	}
	// The same numbers from the build of step 1, which read requests (the first run): those parts name step 2, the rest
	// stands, and the run is incomplete.
	r.ReadsRequests = true
	r.judge()
	for _, c := range r.Checks {
		switch c.ID {
		case "request_before_encrypted", "request_before_unencrypted", "request_after_encrypted", "request_after_unencrypted", "request_delivered", "requests_dropped":
			if c.Verdict != NotObserved || c.Why != whyStep2 || !slices.Contains(c.DependsOn, onStep2) {
				bad("first run: " + c.ID)
			}
		default:
			if c.Verdict != Pass {
				bad("first run: " + c.ID)
			}
		}
	}
	if r.Result != "incomplete" || !strings.Contains(r.Summary(), firstRun) {
		bad("the first run's result")
	}
	r.ReadsRequests = false
	r.judge()
	if r.Ended != "finished" || !r.Connected || !r.ApprovalOffered || r.Steps["waiting_code"] != 1 || r.Steps["waiting_password"] != 1 || strings.Join(r.Methods, ",") != "app,approve" || !r.CodeUsed || !r.Approved || r.SecondSignIn != Seen {
		bad("the sign-in")
	}
	if !r.PINAsked || !r.PINAccepted || r.PINTries != 2 || r.SignInErrors["wrong_pin"] != 1 || r.Chats != 1 || r.ChatsRead != 1 || r.HistoryDays != 2 {
		bad("the import")
	}
	if r.Kills != 20 || r.KillsConnected != 20 || r.Terms != 1 || r.TermsConnected != 1 || r.OtherUser != 0 || r.NewSignIns != 0 || r.RestoreBad != 0 || r.RestoreSentEncrypted < 21 || r.RestoreGotEncrypted != r.RestoreSentEncrypted || r.RestoreSentPlain < 21 || r.RestoreGotPlain != r.RestoreSentPlain {
		bad("the restores")
	}
	if r.SyncStops != 5 || r.SyncConnected != 5 || r.SyncWhileDown == 0 {
		bad("the sync answers")
	}
	for i, x := range []Resend{r.RefusedEncrypted, r.RefusedPlain, r.KilledEncrypted, r.KilledPlain} {
		if x.Outcome != Seen || !x.Again || x.Refused == 0 || x.Early || x.Times < 1 || !x.NewConn || x.Way != []string{"", sentAgain}[i%2] {
			bad(fmt.Sprint("what was refused and sent again ", i))
		}
	}
	if r.MostSetAside != 0 || r.LostTotal != 0 || r.EverFull || r.EndSetAside != 0 || r.EndWaiting != 0 || !r.EndCounted || r.Undelivered != 0 {
		bad("the connector's own counts")
	}
	if len(r.Stretches) != 1 || r.Stretches[0] != (Stretch{Seen, 33, 33, r.Stretches[0].ByLoad, r.Stretches[0].ByPush, 13, 0, 0}) || r.Stretches[0].ByLoad+r.Stretches[0].ByPush != 20 || r.Stretches[0].ByPush == 0 {
		bad("the stretch")
	}
	if len(list(o.markers, "pages")) != 2 || !r.Archive.Range || !r.InboxPage.Range {
		bad("reading on")
	}
	if r.Heartbeats < 2 || r.BadSent != 0 || r.Later != [2]Outcome{Seen, Seen} || r.Owner.Listed != "where_ms69_says" || r.Owner.ToldBy != "device" {
		bad("the rest")
	}
	if r.VoiceIn != (Voice{Seen, "audio/mp4", "mp4", "aac", 28}) || r.VoiceOut.Container != "ogg" || r.VoiceOut.Codec != "opus" || r.VoiceOut.MIME != "audio/ogg" {
		bad("the voice messages")
	}
	if len(r.Sends) != 2 || r.Sends[0] != (Send{State: "accepted", Final: true, Arrived: Seen, Mapped: Seen}) || r.Sends[1] != (Send{State: "accepted", Plain: true, Final: false, Arrived: Seen, Mapped: Seen}) {
		bad("the sends")
	}
	if r.ViewOnceSaved != 0 || r.ExpiryHours != 24 || r.DeleteForYou[0] != (Delete{NotSeen, NotSeen, Seen, true, true}) || r.DeleteForYou[1].Pushed != true || r.DeleteForYou[1].Received != NotSeen || r.DeleteForYou[1].Control != Seen {
		bad("the changes")
	}
	if r.SameIDs.Received == 0 || r.SameIDs.Sent == 0 || r.SameIDs.ReceivedDiffers+r.SameIDs.SentDiffers+r.SameIDs.OtherThread != 0 || r.SameIDs.SentFromHere != Seen || r.SameIDs.Rereads != 1 || r.HistoryRepeats == 0 {
		bad("the ids")
	}
	if len(r.Requests) != 2 || r.Requests[0].Kind != "encrypted" || r.Requests[1].Kind != "unencrypted" || r.Requests[0].Delivered != No || len(r.Requests[0].SeenAs) != 0 || !slices.Contains(r.Requests[0].ThenAs, "push_inbox") || !slices.Contains(r.Requests[0].ThenAs, "row_q") {
		bad("the requests")
	}
	if r.Idle.PeakMiB <= 0 || r.Idle.Seconds < 1 || r.Importing.MeanMiB <= 0 {
		bad("memory and CPU")
	}
	if !r.SignOutAsked || r.SignOutConfirmed || !r.FolderDeleted || r.Deaths != 0 || r.SleptSeconds != 0 || len(r.Owner.Watched) != 3 || !r.AccountSaid || !r.SignInTried {
		bad("the end")
	}
	if o.pins != 2 {
		bad("the second sign-in asked for the PIN")
	}
	if left, _ := os.ReadDir(temp); len(left) != 0 {
		t.Fatalf("%d left in the folder", len(left))
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	clean(t, "the report", out+string(r.Text())+r.Summary())
	// The account's name is on the screen once, where the owner confirms it. Nowhere else.
	clean(t, "the screen", strings.Replace(o.screen.String(), "Facebook signed in this account: "+cName+" (its number ends with 0077).", "", 1))
	if strings.Contains(out, `"other"`) {
		t.Fatalf("a word of the report is not on its list:\n%s", out)
	}
	if !strings.Contains(o.screen.String(), farewellText) || !strings.HasSuffix(strings.TrimSpace(o.screen.String()), lastLine) {
		t.Fatal("it must say at the end what is still at Facebook")
	}
}

// Every part fails, or is not observed, when Facebook or the connector does it wrong: never a pass.
func TestWhatGoesWrongIsReported(t *testing.T) {
	t.Parallel()
	none, bad := NotObserved, Fail
	for _, x := range []struct {
		fault string
		steps string
		id    string
		want  Verdict
		why   string
	}{
		{"early", "requests", "request_before_encrypted", none, whyStep2},
		{"norequest", "requests", "request_after_encrypted", none, whyStep2},
		{"early", "requests", "request_delivered", none, whyStep2},
		{"seen", "look", "no_seen_mark", bad, whyEyeNo},
		{"open", "look", "no_seen_mark", none, whyHidden},
		{"typing", "look", "no_typing", bad, whyEyeNo},
		{"typing", "send", "no_typing", bad, whyEyeNo},
		{"noseencontrol", "look", "no_seen_mark", none, whyNoActive},
		{"notypingcontrol", "look", "no_seen_mark", none, whyNoActive},
		{"notypingcontrol", "look,send,closing", "no_typing", none, whyNoActive},
		{"skipcontrol", "look", "no_typing", none, whyNoActive},
		{"active", "closing", "not_active", bad, whyEyeNo},
		{"active", "send", "not_active", bad, whyEyeNo},
		{"open", "look", "not_active", none, whyHidden},
		{"nocontrol", "look", "not_active", none, whyNoActive},
		{"active", "look", "not_active", bad, whyEyeNo},
		{"undelivered", "send", "text_sent_encrypted", bad, whyNotTaken},
		{"unmapped", "send", "text_sent_unencrypted", bad, whyNotMapped},
		{"noedit", "changes", "edit_encrypted", bad, whyNotArrived},
		{"nounsend", "changes,restores,closing", "unsend_unencrypted", bad, whyNotArrived},
		{"nounsendsent", "changes,restores,closing", "unsend_sent_encrypted", bad, whyNotArrived},
		{"nounsend", "changes", "unsend_unencrypted", none, whyNoRestarts},
		{"none", "changes,closing", "unsend_unencrypted", none, whyNoRestarts},
		{"none", "changes,restores", "delete_for_you_encrypted", none, whyNoControl},
		{"none", "changes,restores,closing", "delete_for_you_unencrypted", Pass, whySeen},
		{"noplain", "changes,restores,closing", "delete_for_you_encrypted", Pass, whySeen},
		{"noplain,nobump", "changes,restores,closing", "delete_for_you_encrypted", none, whyNoPush},
		{"noplain", "changes,restores,closing", "unsend_encrypted", Pass, whySeen},
		{"noplain,nobump", "changes,restores,closing", "unsend_encrypted", none, whyNoControl},
		{"none", "changes", "view_once", Pass, whySeen},
		{"neveropen", "changes", "encryption_change", none, whyNotOnceOpen},
		{"deletes", "changes", "delete_for_you_encrypted", bad, whyDelete},
		{"deletes", "changes", "delete_for_you_unencrypted", bad, whyDelete},
		{"stays", "changes", "disappearing", bad, whyNoExpiry},
		{"plainphoto", "changes", "view_once", bad, whyWrongKind},
		{"otherid", "ids", "same_id_received", bad, whyOtherID},
		{"otherid", "ids", "same_id_sent", bad, whyOtherID},
		{"retry", "refusals", "again_encrypted", bad, whyRetried},
		{"retry", "refusals", "again_kill_encrypted", bad, whyRetried},
		{"none", "refusals", "back_unencrypted", Pass, whySentAgain},
		{"snapshot", "send,refusals", "back_unencrypted", Pass, whyRecovered},
		{"snapshot", "send,refusals", "back_kill_unencrypted", Pass, whyRecovered},
		{"somebodyelse", "refusals", "again_encrypted", none, whySkipped},
		{"somebodyelse", "refusals", "back_kill_unencrypted", none, whySkipped},
		{"sameconnection", "refusals", "again_encrypted", none, whySameConn},
		{"loads30", "stretch", "stretch", Pass, whySeen},
		{"loadsall", "stretch", "stretch", none, whyAllLoaded},
		{"noway", "stretch", "stretch", none, whyNoGap},
		{"gapmissing", "stretch", "stretch", bad, whyMissing},
		{"ownphone", "stretch", "stretch", bad, whyMissing},
		{"sentlate", "stretch", "stretch", none, whyNotOff},
		{"skipstretch", "stretch", "stretch", none, whySkipped},
		{"noplain", "stretch", "stretch", none, whyNoChat},
		{"noarchive", "reading", "read_archive", none, whyNoPlace},
		{"noarchive,noarchivedchat", "reading", "read_archive", none, whyNoChatThere},
		{"noarchive", "reading", "read_further", Pass, whyRange},
		{"nofurther", "reading", "read_further", none, whyNoMore},
		{"unanswered", "reading", "read_archive", none, whyNotAsked},
		{"unanswered", "reading", "read_further", none, whyNoAnswer},
		{"failedtask", "reading", "read_further", none, whyFailedTask},
		{"norange", "reading", "read_further", Pass, whyNoRange},
		{"norangeyet", "reading", "read_further", Pass, whyRange},
		{"skippages", "reading", "read_archive", none, whySkipped},
		{"unlisted", "after", "listed", none, whyNotListed},
		{"listedelsewhere", "after", "listed", Pass, whyElsewhere},
		{"nothingtells", "after", "told_apart", bad, whyNothing},
		{"fewnumbers", "restores", "restarts_arrived_encrypted", bad, whyMissing},
		{"fewnumbers,typo", "restores", "restarts_arrived_encrypted", none, whyThin}, // R8: 1002 was never sent
		{"fewnumbers,slip", "restores", "restarts_arrived_encrypted", none, whyThin}, // R8: 1801 was a slip
		{"missing,typo", "restores", "restarts_arrived_encrypted", Pass, whySeen},
		{"missing,typo", "restores", "sync_answers", none, whyFewer},
		{"gapmissing,typo", "stretch", "stretch", Pass, whySeen},
		{"noinbox", "restores", "restores_kill", bad, whyRestart},
		{"reconnectedonly", "restores", "restores_kill", bad, whyRestart},
		{"otheruser", "restores", "restores_kill", bad, whyRestart},
		{"nosocket", "restores", "restores_kill", bad, whyRestart},
		{"noe2ee", "restores", "restores_kill", bad, whyRestart},
		{"ignoreterm", "restores", "restores_term", bad, whyForced},
		{"othercode", "import", "sign_in_code", none, whyNoCode},
		{"badbackup", "import", "history", bad, whyBadBackup},
		{"late", "refusals", "again_kill_encrypted", none, whyNotRefused},
		{"forget", "refusals", "back_kill_unencrypted", bad, whyNotAgain},
		{"forget", "refusals", "back_unencrypted", bad, whyNotAgain},
		{"forget", "refusals", "again_encrypted", bad, whyOnlyBackup},
		{"missing", "restores", "restarts_arrived_encrypted", bad, whyMissing},
		{"missing", "restores", "restarts_arrived_unencrypted", bad, whyMissing},
		{"missing", "restores", "sync_answers", bad, whyMissing},
		{"noplain", "send", "unsend_unencrypted", none, whyNoChat},
		{"lost", "settle", "lost", bad, whyLost},
	} {
		t.Run(x.fault+" "+x.steps+" "+x.id, func(t *testing.T) {
			t.Parallel()
			o, opts, _ := start(t)
			for _, f := range strings.Split(x.fault, ",") {
				o.fault(f)
			}
			if x.fault == "lost" {
				put(o.markers, "queue", metaEvent{Op: "lost"})
			}
			opts.only, opts.Restores, opts.SyncStops, opts.IdleFor = map[string]bool{}, 2, 1, 50*time.Millisecond
			for _, step := range strings.Split(x.steps, ",") {
				opts.only[step] = true
			}
			// What comes is waited for long enough for a loaded machine; what cannot come is not waited for long.
			switch x.fault {
			case "nosocket", "noe2ee", "noinbox", "reconnectedonly":
				opts.WaitFor = 1500 * time.Millisecond
			case "fewnumbers", "fewnumbers,typo", "fewnumbers,slip":
				opts.WaitFor = 3 * time.Second
			case "plainphoto":
				opts.asks = 5 * time.Second
			case "missing", "missing,typo":
				opts.WaitFor = 12 * time.Second
			case "forget", "snapshot", "somebodyelse", "late":
				opts.WaitFor = 5 * time.Second
			case "gapmissing", "gapmissing,typo", "ownphone":
				opts.asks = 12 * time.Second // the others of the texts come, each with several commits to the disk
			case "ignoreterm":
				opts.TermFor = 300 * time.Millisecond
			}
			if x.fault == "snapshot" {
				o.fault("forget") // nothing is sent again: only the inbox page brings it
			}
			if x.fault == "forget" {
				o.fault("slowbackup")
			}
			if x.fault == "early" {
				opts.HoldFor = time.Second // the request comes while it is watched
				opts.WaitFor = time.Second // this build holds it, and the owner never accepts it: nothing comes
			}
			if x.steps == "ids" {
				opts.only["import"] = true
			}
			r, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			// The parts about requests are judged as on the build of step 1, which read them (the first run).
			r.ReadsRequests = x.why == whyStep2
			if c := find(t, r, x.id); c.Verdict != x.want || c.Why != x.why {
				t.Fatalf("%s: %s\n%s", c.Verdict, c.Why, r.JSON())
			}
			if x.fault == "otheruser" && r.KillsConnected+r.TermsConnected+r.SyncConnected != 0 {
				t.Fatal("another user is not the same user")
			}
			if x.want == bad && r.Result != "fail" {
				t.Fatal(r.Result)
			}
		})
	}
}

// On a build that holds requests each of these is judged. What came is the same; only the rule is there. A request that
// reaches Just Bloom before it is accepted (whyBefore) is judged in TestEachPartIsJudged: the fake provider does not
// hold requests (internal/meta does), so this build cannot be made to deliver one early here.
func TestRequestsInTheSecondRun(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		fault, id string
		want      Verdict
		why       string
	}{
		{"none", "request_before_encrypted", Pass, whySeen},
		{"none", "request_after_unencrypted", Pass, whySeen},
		{"none", "request_delivered", Pass, whySeen},
		{"lostrequest", "request_after_encrypted", Fail, whyNotArrived},
		{"laterequest", "request_after_encrypted", Fail, whyLate},
		{"norequest", "request_after_encrypted", NotObserved, whySkipped},
	} {
		t.Run(x.fault+" "+x.id, func(t *testing.T) {
			t.Parallel()
			o, opts, _ := start(t)
			o.fault(x.fault)
			opts.only, opts.HoldFor = steps("requests"), time.Second
			if x.fault == "lostrequest" {
				opts.WaitFor = 2 * time.Second
			}
			r, err := Run(context.Background(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if r.ReadsRequests {
				t.Fatal("this build holds requests")
			}
			if c := find(t, r, x.id); c.Verdict != x.want || c.Why != x.why {
				t.Fatalf("%s: %s\n%s", c.Verdict, c.Why, r.JSON())
			}
			// The same run on the build of step 1, which read requests (the first run): the part names step 2.
			if r.ReadsRequests = true; find(t, r, x.id).Why != whyStep2 {
				t.Fatalf("first run: %s", r.JSON())
			}
		})
	}
}

// A test text in the wrong kind of chat proves nothing about the other: it is asked for again.
func TestAWrongChatIsAskedForAgain(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("wrongchat")
	opts.only = map[string]bool{"send": true}
	r, err := Run(context.Background(), opts)
	if err != nil || len(r.Sends) != 2 || r.Sends[0].Plain || !strings.Contains(o.screen.String(), "this step needs one in an end-to-end encrypted chat") {
		t.Fatalf("%v %+v\n%s", err, r.Sends, o.screen.String())
	}
}

// Nor does a text from the wrong side: "sent" has to be from the tested account's phone.
func TestATextFromTheWrongSideIsAskedForAgain(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("wrongside")
	opts.only = map[string]bool{"import": true, "ids": true}
	r, err := Run(context.Background(), opts)
	if err != nil || r.SameIDs.Sent == 0 || r.SameIDs.Received == 0 || !strings.Contains(o.screen.String(), "from the wrong side") {
		t.Fatalf("%v %+v\n%s", err, r.SameIDs, o.screen.String())
	}
}

// Nothing happens, and no process starts, until the owner types START.
func TestNothingStartsByItself(t *testing.T) {
	o, opts, temp := start(t)
	opts.Command = func() *exec.Cmd { t.Fatal("a process started"); return nil }
	for _, first := range []string{"", "yes", "start"} {
		o.first = first
		r, err := Run(context.Background(), opts)
		if err == nil || r.Started {
			t.Fatalf("%q started the proof", first)
		}
	}
	if left, _ := os.ReadDir(temp); len(left) != 0 {
		t.Fatal("a folder was made")
	}
}

// Ctrl-C at any question: signed out, the process gone, the folder deleted, and the report still holds no more than counts.
func TestCtrlCSignsOutAndDeletesTheFolder(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"NOT end-to-end", "Email or username", "type TEST", "type ACCEPT", "security code (not shown", "6-digit PIN", "Message request 1", "send the tested account a voice", "unsend that", "takes nothing", "writes its backup", "a page of the archive", "The connector is off now", "leave them there for half a minute", "Next the connector is stopped", "is there a sign-in of today", "One more sign-in"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			o, opts, temp := start(t)
			ctx, cancel := context.WithCancel(context.Background())
			var child *exec.Cmd
			command := opts.Command
			opts.Command = func() *exec.Cmd { child = command(); return child }
			never := make(chan struct{})
			t.Cleanup(func() { close(never) })
			opts.Restores, opts.SyncStops = 1, 1
			o.on = func(text string) (string, bool) {
				if strings.Contains(text, at) {
					if strings.Contains(text, "6-digit PIN") || strings.Contains(text, "voice") {
						vault := ""
						_ = filepath.Walk(temp, func(path string, _ os.FileInfo, _ error) error {
							if filepath.Base(path) == vaultFile {
								vault = path
							}
							return nil
						})
						raw, err := os.ReadFile(vault)
						if err != nil || bytes.Contains(raw, []byte(cCookie)) || bytes.Contains(raw, []byte(cSelf)) {
							t.Errorf("the vault file is not encrypted: %v", err)
						}
					}
					cancel()
					<-never // the keyboard is still waiting
					return "", true
				}
				return "", false
			}
			r, err := Run(ctx, opts)
			if !errors.Is(err, context.Canceled) || r.Ended != "interrupted" || !r.SignOutAsked && at != "NOT end-to-end" && !(r.NotRunning && at == "The connector is off now") || !r.FolderDeleted || r.Result == "pass" {
				t.Fatalf("%s: %v\n%s", at, err, r.JSON())
			}
			if left, _ := os.ReadDir(temp); len(left) != 0 {
				t.Fatalf("%s: the folder is still there", at)
			}
			if child != nil && child.ProcessState == nil {
				t.Fatalf("%s: the connector still runs", at)
			}
		})
	}
}

// A child whose parent was killed ends by itself.
func TestAChildEndsWithItsParent(t *testing.T) {
	_, opts, _ := start(t)
	cmd := opts.Command()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), folderName+"1")
	_ = os.Mkdir(dir, 0o700)
	cfg, _ := json.Marshal(childConfig{Dir: dir, Key: random(32), Admin: "a", CRM: "http://127.0.0.1:1", Session: newID(), Word: "k7q"})
	_, _ = in.Write(append(cfg, '\n'))
	port := 0
	_, _ = fmt.Fscanf(out, "PORT %d\n", &port)
	for auth, status := range map[string]int{"": 401, "Bearer b": 401, "Bearer a": 404} { // 404: there is no session
		for _, path := range []string{reconnectPath, readPath} {
			req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
			req.Header.Set("Authorization", auth)
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode != status {
				t.Fatal(auth, err)
			}
			_ = resp.Body.Close()
		}
	}
	_ = in.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("still running")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("nobody is left to delete the folder, and it is still there")
	}
}

func TestTheReportHoldsOnlyListedWords(t *testing.T) {
	r := &Report{Platform: "Canary Carla", Methods: []string{cText, "app"}, VoiceIn: Voice{MIME: cText}, Sends: []Send{{State: cPeer, Arrived: Outcome(cText)}}, SignInErrors: map[string]int{}}
	count(r.SignInErrors, cText)
	r.Requests = []Request{{Kind: cText, SeenAs: []string{cPeer}}}
	r.HasPlain, r.Owner.Listed, r.SecondSignIn = Answer(cText), cPeer, Outcome(cName)
	r.KilledPlain.Way = cText
	out := string(r.JSON()) + string(r.Text()) + r.Summary()
	for _, c := range []string{"Canary", "canary", cPeer} {
		if strings.Contains(out, c) {
			t.Fatalf("%s", out)
		}
	}
}

func TestUndecryptableAndDuplicatesAreCounted(t *testing.T) {
	c := newCRM("s", "t", newTexts("k7q"))
	bad := normalize.Item{RemoteID: "1:a", Kind: normalize.KindUnsupported, Body: normalize.LineUnreadable, Direction: "inbound"}
	c.item(bad, false)
	c.item(bad, false)
	c.item(normalize.Item{RemoteID: "1:b", Kind: normalize.KindUnsupported, Body: normalize.LineUnreadable}, true)
	c.item(bad, true)
	if c.n.HistoryRepeats != 1 || c.n.Undecryptable != 1 || c.n.Duplicates != 1 || c.n.HistoryBad != 1 {
		t.Fatalf("%+v", c.n)
	}
}

func TestTheVaultFileSurvivesABadNextFile(t *testing.T) {
	dir, key := t.TempDir(), random(32)
	v, err := OpenVault(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Commit(context.Background(), map[string][]byte{"l:login": []byte(cCookie)}, nil); err != nil {
		t.Fatal(err)
	}
	// Killed in the middle of the next commit: half a next file, never renamed.
	_ = os.WriteFile(filepath.Join(dir, vaultFile+".next"), []byte("half"), 0o600)
	again, err := OpenVault(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if rows, _ := again.Load(context.Background()); string(rows["l:login"]) != cCookie {
		t.Fatal("the previous revision is lost")
	}
	if _, err := OpenVault(dir, random(32)); err == nil {
		t.Fatal("another key opened it")
	}
	info, _ := os.Stat(filepath.Join(dir, vaultFile))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%v", info.Mode())
	}
}

func TestSniffAndClock(t *testing.T) {
	for in, want := range map[string]string{"\xff\xf1x": "adts aac", "ID3": "mp3 none", "\x1aE\xdf\xa3": "webm unknown", "RIFF": "wav none", "?": "unknown unknown", "OggS..vorbis": "ogg vorbis"} {
		if c, d := sniff([]byte(in)); c+" "+d != want {
			t.Fatalf("%q: %s %s", in, c, d)
		}
	}
	for in, want := range map[string]float64{"0:01.50": 1.5, "01:02:03": 3723, "1-00:00:01": 86401} {
		if got, err := clock(in); err != nil || got != want {
			t.Fatalf("%s: %v %v", in, got, err)
		}
	}
}
