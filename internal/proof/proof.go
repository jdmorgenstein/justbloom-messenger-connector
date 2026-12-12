// Package proof is the S2 proof (T120 criterion 27): it drives the real
// connector service in a child process against a real account, with its owner
// at the keyboard, and writes a report of counts only. It starts nothing by
// itself: the owner runs cmd/s2-proof and types START. A code, a password and
// a PIN go to the child once over 127.0.0.1 and are kept nowhere. At the end,
// on Ctrl-C and after a crash, it signs the connector out on this Mac and
// deletes its folder. Nothing it can call signs it out at Facebook.
package proof

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/signin"
)

// Console is the owner's keyboard and screen. Secret does not show what is typed. What was typed before a question was
// asked is no answer to it.
type Console interface {
	Say(text string)
	Ask(text string) (string, error)
	Secret(text string) (string, error)
}

// Options are the proof's wiring and pace. Zero values take the defaults.
type Options struct {
	Console  Console
	Command  func() *exec.Cmd // a child: this program again
	TempDir  string
	Restores int           // after SIGKILL
	GapMin   time.Duration // between two restores
	GapMax   time.Duration
	WaitFor  time.Duration // how long one thing may take to arrive
	IdleFor  time.Duration
	// RefuseFor is how long the vault refuses, for one message to come and be left with Meta.
	RefuseFor   time.Duration
	HoldFor     time.Duration // how long a message request is watched before it is accepted
	WatchFor    time.Duration // how long a thing that should not come is waited for
	LingerFor   time.Duration // before asking whether the account is still shown as active
	SyncStops   int           // extra stops, a few seconds after a start
	SyncAfter   time.Duration // ... at most this long after it
	DownFor     time.Duration // ... with the connector off this long before it
	Heartbeat   time.Duration // how often the connector tells its counts
	Reconnect   time.Duration // least time between two connections of one process
	ImportStall time.Duration // the import ends after this long without a page ...
	ImportMax   time.Duration // ... and after this long in all
	RefuseMax   time.Duration // the vault takes commits again after this long, whatever the owner does
	TermFor     time.Duration // how long a child may take to end after a SIGTERM
	Poll        time.Duration
	Save        func(*Report) // called after each step, so a lost terminal does not lose the report

	only map[string]bool  // tests: these steps only
	asks time.Duration    // tests: how long one thing is waited for before its owner is asked; WaitFor when 0
	wall func() time.Time // tests: the clock on the wall
	word string           // tests: the run's word
}

// TestText is what the owner sends from here, after pressing Enter, behind the run's word.
const TestText = "JustBloom test message. You can delete it."

func (t *texts) message() string { return t.word + " " + TestText }

// The batches of part d, and the stops and restarts criterion 27 asks for.
var stretches = [3]int{30, 60, 120}

// spare is how many more texts are asked for, so that one that was skipped does not cost the run.
const spare = 3

const (
	wantKills     = 20
	wantSyncStops = 5
)

// stopCodes are Facebook's answers in a sign-in that stop the run, like a stop of a connected account.
var stopCodes = []string{"check_needed", "rate_limited", "blocked", "signed_out"}

// The words the owner types before something that a key pressed by mistake must not start.
const (
	StartWord  = "START"
	testWord   = "TEST"   // this is the account he means to test [O1]
	acceptWord = "ACCEPT" // he accepts that Meta may lock or flag it [O1]
	againWord  = "SIGNIN"
)

// Why a run ends before its end.
var (
	errEnded   = errors.New("proof: the sign-in ended")
	errWrong   = errors.New("proof: the owner did not confirm the account and the risk")
	errStopped = errors.New("proof: Facebook stopped the session")
	errConnect = errors.New("proof: it could not connect")
	errDied    = errors.New("proof: the connector ended by itself")
	errOwner   = errors.New("proof: the owner ended it")
)

// reason is an error that ends the run as failed. Its text is a fixed word of the report.
type reason string

func (r reason) Error() string { return string(r) }

// child is one running connector.
type child struct {
	cmd    *exec.Cmd
	exited chan struct{}
	// Set before this process ends it. An end without it is the connector's own.
	expected bool
}

type run struct {
	o       Options
	r       *Report
	crm     *crm
	dir     string
	key     []byte
	admin   string
	session string
	crmURL  string
	http    *http.Client
	*texts

	mu          sync.Mutex
	child       *child
	died        bool
	deaf        bool // what the child says is not read any more
	told        bool // the owner was told why it ends
	port        int
	account     string // compared in memory, never written
	sights      *sights
	codes       int
	over        bool      // signed out: what is asked now is only about what the owner sees
	noPIN       bool      // the second sign-in asks for no PIN
	expect      string    // the account the second sign-in must be
	peers       [2]string // who writes in each kind of chat: encrypted, not
	deleted     [2]forYou // what was deleted "for you"
	unsent      [2]forYou // what was unsent for everyone: a received and a sent text
	signedIn    int       // steps of the sign-in that were sent: any more is a sign-in step after a restart
	based       bool      // signedIn is known
	lastStop    time.Time // the last time the connector was ended
	start       time.Time // with the monotonic clock, which stands still while the Mac sleeps
	importMeter *meter
}

type forYou struct{ in, out int }

func (o *Options) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	if o.Restores == 0 {
		o.Restores = wantKills
	}
	set(&o.GapMin, 30*time.Second)
	set(&o.GapMax, 2*time.Minute)
	set(&o.WaitFor, 3*time.Minute)
	set(&o.asks, o.WaitFor)
	set(&o.IdleFor, 5*time.Minute)
	set(&o.RefuseFor, 45*time.Second)
	set(&o.HoldFor, 2*time.Minute)
	set(&o.RefuseMax, 2*time.Minute)
	set(&o.WatchFor, time.Minute)
	set(&o.LingerFor, 5*time.Minute)
	set(&o.SyncAfter, 8*time.Second)
	set(&o.DownFor, time.Minute)
	set(&o.Heartbeat, time.Minute)
	set(&o.Reconnect, time.Minute)
	set(&o.ImportStall, 8*time.Minute)
	set(&o.ImportMax, 30*time.Minute)
	set(&o.TermFor, 20*time.Second)
	if o.SyncStops == 0 {
		o.SyncStops = wantSyncStops
	}
	set(&o.Poll, time.Second)
	if o.wall == nil {
		o.wall = time.Now
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func between(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)))
	return lo + time.Duration(n.Int64())
}

func newID() string {
	b := random(16)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func newReport() *Report {
	off, none := Resend{Outcome: NotRun}, Delete{Received: NotRun, Sent: NotRun, Control: NotRun}
	return &Report{Platform: "messenger_lite_ios", Steps: map[string]int{}, SignInErrors: map[string]int{}, NeedsPerson: map[string]int{}, Log: map[string]int{}, Methods: []string{},
		Unsend: [2]Change{{Outcome: NotRun}, {Outcome: NotRun}}, Edit: [2]Change{{Outcome: NotRun}, {Outcome: NotRun}}, Disappearing: Change{Outcome: NotRun}, ViewOnce: Change{Outcome: NotRun},
		DeleteForYou: [2]Delete{none, none}, UnsendSent: [2]Change{{Outcome: NotRun}, {Outcome: NotRun}}, Later: [2]Outcome{NotRun, NotRun}, OnceOpen: NotAsked, Archived: NotAsked, Stretches: []Stretch{}, ReadOn: NotRun, VoiceIn: Voice{Outcome: NotRun}, VoiceOut: Voice{Outcome: NotRun},
		RefusedEncrypted: off, RefusedPlain: off, KilledEncrypted: off, KilledPlain: off, SecondSignIn: NotRun, SameIDs: SameIDs{SentFromHere: NotRun}, HasPlain: NotAsked,
		Owner: OwnerSaw{[]Watch{}, NotAsked, string(NotAsked), string(NotAsked)}, Ended: "failed", Sends: []Send{}, Requests: []Request{}}
}

func newRun(o Options, r *Report) *run {
	p := &run{o: o, r: r, key: random(32), admin: hex.EncodeToString(random(32)), session: newID(), http: &http.Client{Timeout: 5 * time.Minute}, sights: newSights(), texts: newTexts(newWord())}
	if o.word != "" {
		p.texts = newTexts(o.word)
	}
	p.start = time.Now()
	return p
}

// readsRequests says whether this build hands over message requests, as it does until step 2 of T120's list is built.
func readsRequests() bool {
	return filter.Keep(provider.Thread{Type: provider.ThreadOneToOne, Folder: provider.FolderRequests, PeerKind: provider.PeerPerson, PeerID: "2"}, "1")
}

// Run runs the proof. It always cleans up, whatever happens before, and answers the report as far as it got.
func Run(ctx context.Context, o Options) (r *Report, err error) {
	o.defaults()
	r = newReport()
	r.ReadsRequests = readsRequests()
	p := newRun(o, r)
	defer func() {
		// A crash outside the steps, after they were cleaned up: what is still at Facebook is said all the same.
		if recover() != nil {
			r.Ended, r.Reason, err = "failed", "crash", reason("crash")
			p.farewell()
		}
	}()
	o.Console.Say(intro)
	if r.ReadsRequests {
		o.Console.Say(introRequests)
	}
	if word, err := p.ask(ctx, "Type "+StartWord+" and press Enter to start. Anything else stops here."); err != nil || word != StartWord {
		r.Ended = "interrupted"
		return r, errors.New("not started")
	}
	r.Started = true
	p.start = time.Now()
	began := o.wall()
	err = p.whole(ctx, p.steps)
	p.counts()
	// The Mac's own clock stands still while it sleeps; the one on the wall does not.
	r.SleptSeconds = int(o.wall().Round(0).Sub(began.Round(0)).Seconds() - time.Since(p.start).Seconds() + 0.5)
	if err == nil {
		err = p.after(ctx)
	}
	var why reason
	switch {
	case p.stopped() == connectFailed || p.stopped() == "" && errors.Is(err, errConnect):
		r.Ended, err = "could_not_connect", nil
		r.NeedsPerson = map[string]int{connectFailed: 1}
	case p.stopped() != "" || errors.Is(err, errStopped):
		// Whatever ended it then: that Facebook stopped the session is said first.
		r.Ended, err = "stopped_by_facebook", nil
		if why := p.stopped(); why != "" {
			r.NeedsPerson = map[string]int{why: 1}
		}
	case ctx.Err() != nil:
		r.Ended, err = "interrupted", ctx.Err()
	case err == nil:
		r.Ended = "finished"
	case errors.Is(err, errEnded):
		r.Ended, err = "signin_failed", nil
	case errors.Is(err, errWrong):
		r.Ended, err = "wrong_account", nil
	case errors.Is(err, errDied):
		r.Ended, err = "connector_died", nil
	case errors.Is(err, errOwner):
		r.Ended, err = "stopped_by_owner", nil
	case errors.As(err, &why):
		r.Reason = word(string(why))
	default:
		r.Reason = "other"
	}
	p.farewell()
	return r, err
}

// farewell is the last thing on the screen: what is still at Facebook, whatever happened here.
func (p *run) farewell() {
	if !p.r.SignInTried {
		p.o.Console.Say("No password was given to Facebook.")
	} else {
		p.o.Console.Say(farewellText)
		if p.r.SignIns > 1 {
			p.o.Console.Say(fmt.Sprintf("THERE WERE %d SIGN-INS IN THIS RUN. Remove the %d newest ones you do not recognise.", p.r.SignIns, p.r.SignIns))
		}
	}
	p.o.Console.Say(lastLine)
}

// whole makes the folder and the stand-in backend, runs the steps, and always cleans up, after a crash of its own too.
func (p *run) whole(ctx context.Context, steps func(context.Context, string) error) (err error) {
	dir, err := os.MkdirTemp(p.o.TempDir, folderName)
	if err != nil {
		return reason("folder")
	}
	p.dir = dir
	token := hex.EncodeToString(random(32))
	p.crm = newCRM(p.session, token, p.texts)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.removeFolder()
		return reason("port")
	}
	srv := &http.Server{Handler: p.crm, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, ErrorLog: quiet}
	go func() { _ = srv.Serve(ln) }()
	p.crmURL = "http://" + ln.Addr().String()
	defer func() {
		if recover() != nil {
			err = reason("crash")
		}
		p.cleanUp()
		_ = srv.Close()
	}()
	return steps(ctx, token)
}

func (p *run) save() {
	if p.o.Save != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.o.Save(p.r)
	}
}

// counts copies the backend's counters into the report.
func (p *run) counts() {
	if p.crm == nil {
		return
	}
	p.crm.get(func(c *crm) {
		p.r.Chats, p.r.ChatsRead, p.r.Pages, p.r.HistoryItems, p.r.HistoryBad = c.n.Chats, c.n.ChatsRead, c.n.Pages, c.n.HistoryItems, c.n.HistoryBad
		p.r.Heartbeats, p.r.EndCounted = c.beats, c.beats >= 2 && c.beatAt.After(c.itemAt) && !c.itemAt.IsZero()
		p.r.HistoryDays, p.r.HistoryVoices, p.r.HistoryRepeats = c.days(time.Now()), c.audio, c.n.HistoryRepeats
		p.r.MostSetAside, p.r.MostWaiting, p.r.LostTotal, p.r.EverFull = c.intake.MostAside, c.intake.MostWaiting, c.intake.Lost, c.full
		p.r.EndSetAside, p.r.EndWaiting = c.intake.SetAside, c.intake.Waiting
		p.r.LiveItems, p.r.Undecryptable, p.r.Duplicates, p.r.ViewOnceSaved = c.n.LiveItems, c.n.Undecryptable, c.n.Duplicates, c.n.ViewOnceSaved
		p.r.Challenges, p.r.RequestsDropped = c.n.Challenges, c.n.RequestsDropped
	})
	if why := p.stopped(); why != "" {
		p.r.NeedsPerson = map[string]int{why: 1}
	}
	s := p.sights.same()
	s.Rereads, s.SentFromHere = p.r.SameIDs.Rereads, p.r.SameIDs.SentFromHere
	p.r.SameIDs = s
	_, p.r.BackupBad = p.sights.readable()
	p.sights.get(func(s *sights) {
		p.r.Reconnects, p.r.Refused = s.asked, s.refusal
		p.r.RequestRows, p.r.BadSent = s.held, len(s.undecided)
		if p.based && s.logins > p.signedIn {
			p.r.NewSignIns = max(p.r.NewSignIns, s.logins-p.signedIn)
		}
	})
	for k, f := range p.unsent {
		if f.in > 0 && p.crm.unsent(f.in) {
			p.r.Unsend[k].Outcome = Seen
		}
		if f.out > 0 && p.crm.unsent(f.out) {
			p.r.UnsendSent[k].Outcome = Seen
		}
	}
	// A delete may come long after it was made, with a later connection. So it is looked at again after every step.
	for k, f := range p.deleted {
		d := &p.r.DeleteForYou[k]
		if f.in > 0 && p.crm.unsent(f.in) {
			d.Received = Seen
		}
		if f.out > 0 && p.crm.unsent(f.out) {
			d.Sent = Seen
		}
	}
	p.mu.Lock()
	if p.died {
		p.r.Deaths = max(p.r.Deaths, 1)
	}
	p.mu.Unlock()
}

func (p *run) steps(ctx context.Context, token string) error {
	a, err := p.answer(ctx, "Is there a chat between the tested account and your other account that is NOT end-to-end encrypted, or can you start one?")
	if err != nil {
		return err
	}
	p.r.HasPlain = a
	if err := p.spawn(ctx); err != nil {
		return err
	}
	if err := p.signIn(ctx, token); err != nil {
		return err
	}
	for _, s := range []struct {
		name string
		f    func(context.Context) error
	}{
		{"import", p.importing}, {"requests", p.requests}, {"look", p.look}, {"send", p.send}, {"voices", p.voices}, {"changes", p.changes},
		{"ids", p.ids}, {"reading", p.reading}, {"refusals", p.refusals}, {"stretch", p.stretch}, {"restores", p.restores}, {"closing", p.closing}, {"settle", p.settle},
	} {
		if p.o.only != nil && !p.o.only[s.name] {
			continue
		}
		err := s.f(ctx)
		if err == nil {
			err = p.ended(ctx)
		}
		p.counts()
		p.save()
		if err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- the child

func (p *run) spawn(ctx context.Context) error {
	if err := p.ended(ctx); err != nil {
		return err // nothing is started for an account Facebook asks something of
	}
	if p.r.Connected && !p.based {
		// Every step of the sign-in was sent by the process before: what a later one sends is a new sign-in.
		p.sights.get(func(s *sights) { p.signedIn = s.logins })
		p.based = true
	}
	p.sights.process()
	cmd := p.o.Command()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // Ctrl-C reaches only this process
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return reason("connector_start")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return reason("connector_start")
	}
	if err := cmd.Start(); err != nil {
		return reason("connector_start")
	}
	refused := 0
	p.sights.get(func(s *sights) { refused = s.refusal })
	cfg, _ := json.Marshal(childConfig{Dir: p.dir, Key: p.key, Admin: p.admin, CRM: p.crmURL, Session: p.session, Heartbeat: p.o.Heartbeat, Reconnect: p.o.Reconnect, Word: p.word, Refused: refused})
	_, werr := stdin.Write(append(cfg, '\n'))
	clear(cfg)
	ports, kid := make(chan int, 1), &child{cmd: cmd, exited: make(chan struct{})}
	p.mu.Lock()
	p.child, p.port = kid, 0 // the port of the one before may be somebody else's
	p.mu.Unlock()
	go func() {
		p.listen(stdout, ports)
		_ = cmd.Wait()
		p.mu.Lock()
		if !kid.expected {
			p.died = true
		}
		p.mu.Unlock()
		close(kid.exited)
	}()
	if werr != nil {
		return reason("connector_start")
	}
	select {
	case port := <-ports:
		p.mu.Lock()
		p.port = port
		p.mu.Unlock()
		return nil
	case <-kid.exited:
		return reason("connector_start")
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(30 * time.Second):
		return reason("connector_start")
	}
}

// listen reads what the child says until it ends.
func (p *run) listen(out io.Reader, ports chan<- int) {
	defer func() {
		if recover() != nil {
			// What the child says from here on is lost, so the run cannot go on.
			p.mu.Lock()
			p.deaf = true
			p.mu.Unlock()
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	lines := bufio.NewScanner(out)
	for lines.Scan() {
		line := lines.Text()
		if n, ok := strings.CutPrefix(line, "PORT "); ok {
			port, _ := strconv.Atoi(n)
			select {
			case ports <- port:
			default:
			}
		} else if raw, ok := strings.CutPrefix(line, seeLine); ok {
			var x sight
			if json.Unmarshal([]byte(raw), &x) == nil {
				p.sights.add(x)
			}
		} else if isLog(line) {
			var l struct {
				Event string `json:"event"`
			}
			_ = json.Unmarshal([]byte(line), &l)
			p.mu.Lock()
			count(p.r.Log, strings.TrimPrefix(l.Event, "messenger_"))
			p.mu.Unlock()
		}
	}
}

// stop ends the child with a signal and waits for it. It answers whether the child ended by that signal, and not because it had to be killed.
func (p *run) stop(sig os.Signal) (obeyed bool) {
	p.mu.Lock()
	kid := p.child
	if kid != nil && !p.died {
		kid.expected = true
	}
	p.mu.Unlock()
	if kid == nil {
		return false
	}
	obeyed = true
	p.lastStop = time.Now()
	_ = kid.cmd.Process.Signal(sig)
	select {
	case <-kid.exited:
	case <-time.After(p.o.TermFor):
		obeyed = false
		_ = kid.cmd.Process.Kill()
		<-kid.exited
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.child = nil
	if obeyed && !endedBy(kid.cmd.ProcessState, sig) {
		p.died = true // it ended in another way, before the signal or after it
	}
	return obeyed && !p.died
}

// endedBy says whether a process ended by this signal: killed by it, or with an end of its own that says so.
func endedBy(state *os.ProcessState, sig os.Signal) bool {
	if state == nil {
		return true
	}
	ws, ok := state.Sys().(syscall.WaitStatus)
	return !ok || ws.Signaled() && ws.Signal() == sig || sig == syscall.SIGTERM && ws.Exited() && ws.ExitStatus() == 0
}

func (p *run) alive() bool {
	p.mu.Lock()
	kid := p.child
	p.mu.Unlock()
	if kid == nil {
		return false
	}
	select {
	case <-kid.exited:
		return false
	default:
		return true
	}
}

func (p *run) call(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		defer clear(data)
		rd = bytes.NewReader(data)
	}
	return p.request(ctx, method, "/sessions/"+p.session+path, rd)
}

func (p *run) request(ctx context.Context, method, path string, rd io.Reader) (map[string]any, error) {
	if !p.alive() {
		if ended := p.ended(ctx); ended != nil {
			return nil, ended // it ended by itself, or the run is over
		}
		return nil, reason("connector_silent") // its port may be somebody else's by now
	}
	p.mu.Lock()
	port := p.port
	p.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.admin)
	resp, err := p.http.Do(req)
	if err != nil {
		if ended := p.ended(ctx); ended != nil {
			return nil, ended
		}
		return nil, reason("connector_silent")
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out, nil
}

// cleanUp signs out, stops the child and deletes the folder, and says what of it was done. It runs to its end even
// after Ctrl-C. With no child running it starts none: that would connect to Facebook, only to delete what is here.
func (p *run) cleanUp() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p.over = true
	p.endMeter()
	_ = os.Remove(filepath.Join(p.dir, refuseFile))
	p.mu.Lock()
	ready := p.port != 0
	p.mu.Unlock()
	running := p.alive()
	alive := running && ready // one that has just been started knows no session yet
	if alive {
		if ans, err := p.call(ctx, http.MethodDelete, "", nil); err == nil {
			// An answer about a session says how much was not delivered; one about none does not.
			n, isSession := ans["undelivered"].(float64)
			p.r.SignOutAsked, p.r.Undelivered = isSession, int(n)
			p.r.SignOutConfirmed = ans["remoteStopped"] == true
		}
	}
	if running {
		p.stop(syscall.SIGTERM)
	}
	p.r.NotRunning = !alive
	p.removeFolder()
	clear(p.key)
	switch {
	case !p.r.SignInTried:
	case p.r.SignOutAsked:
		p.o.Console.Say("The connector forgot the sign-in on this Mac.")
	case !alive:
		p.o.Console.Say("The connector was not running any more, so it was not asked to forget the sign-in. It was in the folder.")
	default:
		p.o.Console.Say("The connector did NOT answer when it was asked to forget the sign-in.")
	}
}

func (p *run) removeFolder() {
	p.r.FolderDeleted = os.RemoveAll(p.dir) == nil
	if p.r.FolderDeleted {
		p.o.Console.Say("The folder with the sign-in was deleted.")
	} else {
		p.o.Console.Say("The folder with the sign-in could NOT be deleted. Its key was only in memory, so nobody can open it. Delete it yourself: rm -rf '" + p.dir + "'")
	}
}

// ---------------------------------------------------------------- the owner

// ask waits for a line, or for Ctrl-C.
func (p *run) ask(ctx context.Context, text string) (string, error) {
	if err := p.ended(ctx); err != nil {
		return "", err
	}
	return p.read(ctx, text, p.o.Console.Ask)
}
func (p *run) secret(ctx context.Context, text string) (string, error) {
	if err := p.ended(ctx); err != nil {
		return "", err
	}
	return p.read(ctx, text, p.o.Console.Secret)
}

func (p *run) read(ctx context.Context, text string, from func(string) (string, error)) (string, error) {
	type line struct {
		s   string
		err error
	}
	got := make(chan line, 1)
	go func() {
		l := line{err: reason("keyboard")}
		defer func() {
			_ = recover()
			got <- l
		}()
		s, err := from(text)
		if l.s = strings.TrimSpace(s); err == nil {
			l.err = nil
		}
	}()
	// While the owner is away the run still ends when it must.
	look := time.NewTicker(p.o.Poll)
	defer look.Stop()
	for {
		select {
		case l := <-got:
			return l.s, l.err
		case <-ctx.Done():
			return "", ctx.Err()
		case <-look.C:
			if err := p.ended(ctx); err != nil {
				return "", err
			}
		}
	}
}

// choose asks until one of the words is typed. Enter alone is none of them, unless one is empty.
func (p *run) choose(ctx context.Context, text string, words ...string) (string, error) {
	for {
		a, err := p.ask(ctx, text)
		if err != nil {
			return "", err
		}
		if a = strings.ToLower(a); slices.Contains(words, a) {
			return a, nil
		}
	}
}

// until polls until ok, the wait is over, or there is no point in waiting (see ended).
func (p *run) until(ctx context.Context, wait time.Duration, ok func() bool) bool {
	end := time.Now().Add(wait)
	for !ok() {
		if time.Now().After(end) || p.ended(ctx) != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(p.o.Poll):
		}
	}
	return true
}

// stopped is why nothing more is asked of Facebook, or "".
func (p *run) stopped() (why string) {
	p.sights.get(func(s *sights) { why = s.stopped })
	if (why == "" || why == connectFailed) && p.crm != nil {
		p.crm.get(func(c *crm) {
			if c.stopped != "" {
				why = word(c.stopped)
			}
		})
	}
	return
}

// ended says whether the run must end: Ctrl-C, Facebook asked for something or refused, or the connector died. Every
// wait, every question and every start of a connector looks here first.
func (p *run) ended(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if p.over {
		return nil
	}
	tell := func(text string) {
		p.mu.Lock()
		told := p.told
		p.told = true
		p.mu.Unlock()
		if !told {
			p.o.Console.Say(text)
		}
	}
	if why := p.stopped(); why == connectFailed {
		tell("It could not connect, or not stay connected. That need not be Facebook: look at this Mac's network. Nothing more is tried.")
		return errConnect
	} else if why != "" {
		tell("Facebook stopped the session: " + why + ". Nothing more is tried. Sign in to the tested account at facebook.com and see what it asks. Whether there is another run is yours to decide, after at least 24 hours.")
		return errStopped
	}
	p.mu.Lock()
	died, deaf := p.died, p.deaf
	p.mu.Unlock()
	if deaf {
		return reason("crash")
	}
	if died {
		tell("The connector ended by itself. The proof ends here.")
		return errDied
	}
	return nil
}

// action asks the owner to do one thing and waits for it to arrive.
func (p *run) action(ctx context.Context, text string, arrived func(c *crm) bool) (Outcome, error) {
	a, err := p.choose(ctx, text+pressEnter, "", "skip")
	if err != nil {
		return NotRun, err
	}
	if a == "skip" {
		return Skipped, nil
	}
	return p.wait(ctx, arrived)
}

const pressEnter = " Then press Enter here. (skip + Enter to leave it out)"

// wait waits for one thing to arrive, and longer while the owner asks for it. That it did not come needs a typed word.
func (p *run) wait(ctx context.Context, arrived func(c *crm) bool) (Outcome, error) {
	for {
		ok := p.until(ctx, p.o.asks, func() bool {
			var yes bool
			p.crm.get(func(c *crm) { yes = arrived(c) })
			return yes
		})
		if ok {
			p.o.Console.Say("It came.")
			return Seen, nil
		}
		if err := p.ended(ctx); err != nil {
			return NotRun, err
		}
		a, err := p.choose(ctx, "It did not come. Check that it was sent, exactly as written. (again + Enter to wait longer, none + Enter to note that it did not come)", "again", "none")
		if err != nil {
			return NotRun, err
		}
		if a == "none" {
			return NotSeen, nil
		}
	}
}

// answer asks a yes-or-no question.
func (p *run) answer(ctx context.Context, text string) (Answer, error) {
	a, err := p.choose(ctx, text+" (yes, no or unsure)", "yes", "y", "no", "n", "unsure")
	if err != nil {
		return NotAsked, err
	}
	switch a[0] {
	case 'y':
		return Yes, nil
	case 'n':
		return No, nil
	}
	return Unsure, nil
}

// ---------------------------------------------------------------- sign-in and import

func (p *run) signIn(ctx context.Context, token string) error {
	ans, err := p.call(ctx, http.MethodPut, "", map[string]string{"deliveryToken": token})
	if err != nil {
		return err
	}
	wrongPIN := 0
	last, via, refused := "", "", 0
	for {
		state, _ := ans["state"].(string)
		if state != last {
			count(p.r.Steps, state)
			last = state
		}
		if code, _ := ans["error"].(string); code != "" {
			count(p.r.SignInErrors, code)
			p.o.Console.Say("Facebook's answer: " + word(code))
			if slices.Contains(stopCodes, code) {
				p.sights.add(sight{K: "stop", Row: code})
				return p.ended(ctx)
			}
		}
		step := map[string]string{}
		switch signin.State(state) {
		case signin.StateReady, signin.StateConnectedPIN:
			p.r.Connected = true
			if err := p.confirm(ctx, ans); err != nil {
				return err
			}
			p.r.CodeUsed = p.r.CodeUsed || via == "code"
			p.r.OtherCode = p.r.OtherCode || via == "other"
			p.r.Approved = p.r.Approved || via == "approval"
			if signin.State(state) == signin.StateReady {
				return nil
			}
			p.r.PINAsked = true
			refusedPIN := false
			p.sights.get(func(s *sights) { refusedPIN = s.pinNo })
			if wrongPIN >= 3 || p.noPIN || refusedPIN {
				step["step"] = "skip_pin"
				p.endMeter()
				break
			}
			pin, err := p.secret(ctx, "The 6-digit PIN of the end-to-end encrypted chats (not shown; Enter to skip): ")
			if err != nil {
				return err
			}
			if pin == "" {
				step["step"] = "skip_pin"
				p.endMeter()
			} else {
				step["step"], step["pin"] = "pin", pin
				// The import starts the moment the PIN is taken, and a small one is over before anybody looks.
				if p.importMeter != nil {
					p.importMeter.read()
				}
				p.importMeter = p.meter(p.o.Poll / 5)
				p.r.PINTries++
				wrongPIN++
			}
		case signin.StateWaitingPassword:
			user, err := p.ask(ctx, "Email or username of the account you mean to test, your own (shown while you type, so that you see which account it is). Type it yourself; don't let a password manager type it: ")
			if err != nil {
				return err
			}
			pass, err := p.secret(ctx, "Password (not shown): ")
			if err != nil {
				return err
			}
			step["step"], step["username"], step["password"] = "password", user, pass
		case signin.StateWaitingChoice:
			list := []string{}
			for _, m := range asList(ans["methods"]) {
				list = append(list, word(m))
				if m == string(provider.MethodApprove) {
					p.r.ApprovalOffered = true
				}
			}
			p.r.Methods, p.r.WaysShown = list, true
			m, err := p.ask(ctx, "How to confirm, one of: "+strings.Join(list, ", ")+". Type one of these words: ")
			if err != nil {
				return err
			}
			step["step"], step["method"] = "choose", m
		case signin.StateWaitingCode:
			p.r.OtherWay = p.r.OtherWay || ans["anotherWay"] == true
			code, err := p.secret(ctx, "The security code (not shown; another + Enter for another way): ")
			if err != nil {
				return err
			}
			if code == "another" {
				step["step"] = "another_way"
			} else {
				step["step"], step["code"] = "code", code
				via = "other"
				if kind, _ := ans["codeKind"].(string); slices.Contains([]string{"app", "sms", "whatsapp", "backup"}, kind) {
					via = "code" // a second factor, and not a code Facebook sends when it is in doubt
				}
			}
		case signin.StateWaitingApproval:
			p.r.ApprovalOffered = true
			a, err := p.ask(ctx, "Approve the sign-in on your other device, then press Enter here (another + Enter for another way): ")
			if err != nil {
				return err
			}
			if strings.EqualFold(a, "another") && ans["anotherWay"] == true {
				step["step"] = "another_way"
				break
			}
			via = "approval"
			p.until(ctx, 11*time.Minute, func() bool {
				ans, err = p.call(ctx, http.MethodGet, "", nil)
				return err != nil || ans["state"] != string(signin.StateWaitingApproval)
			})
			if err != nil || ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			continue
		case signin.StateStarting:
			p.until(ctx, 2*time.Minute, func() bool {
				ans, err = p.call(ctx, http.MethodGet, "", nil)
				return err != nil || ans["state"] != string(signin.StateStarting)
			})
			if err != nil || ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			if ans["state"] == string(signin.StateStarting) {
				p.o.Console.Say("Facebook did not finish the sign-in in two minutes. It ends here.")
				return errEnded
			}
			continue
		default:
			p.o.Console.Say("The sign-in ended here. If Facebook had taken the password and the code, it may still list this sign-in: see the end.")
			return errEnded
		}
		pinned := step["step"] == "pin"
		if step["step"] == "password" {
			if !p.r.SignInTried {
				p.r.SignIns++
			}
			p.r.SignInTried = true
		}
		next, err := p.call(ctx, http.MethodPost, "/sign-in", step)
		clear(step)
		if err != nil {
			return err
		}
		if next["state"] == nil {
			// Refused, and nothing was passed on: a malformed answer, or the step is over. Where it stands is asked for.
			code, _ := next["error"].(string)
			count(p.r.SignInErrors, code)
			p.o.Console.Say("That was not taken: " + word(code))
			if refused++; refused == 3 {
				p.o.Console.Say("Not taken three times in a row. The sign-in ends here.")
				return errEnded
			}
			pinned = false
			if next, err = p.call(ctx, http.MethodGet, "", nil); err != nil {
				return err
			}
		} else {
			refused = 0
		}
		if pinned && next["error"] == nil && next["state"] == string(signin.StateReady) {
			p.r.PINAccepted = true
		}
		ans = next
	}
}

func asList(v any) (out []string) {
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return
}

// confirm shows which account Facebook signed in, on the screen only, and needs two typed words before anything is done
// with it: that it is the account the owner means to test, and that he accepts that Meta may lock or flag it [O1]. It is
// asked once.
func (p *run) confirm(ctx context.Context, ans map[string]any) error {
	acct, _ := ans["account"].(map[string]any)
	id, _ := acct["id"].(string)
	name, _ := acct["name"].(string)
	name = plainName(name) + " (its number ends with " + id[max(0, len(id)-4):] + ")"
	if p.account != "" {
		return nil
	}
	p.account = id
	if p.expect != "" {
		if id != p.expect {
			p.o.Console.Say("That is another account than before. It ends here.")
			return errWrong
		}
		return nil
	}
	for _, q := range []struct{ text, word string }{
		{"Facebook signed in this account: " + name + ". If that is the account you mean to test, and only then, type " + testWord + " and press Enter. Anything else ends here: ", testWord},
		{"Meta may lock or flag this account: a run makes about 40 connections and 20 kill-and-restores. If you accept that, and only then, type " + acceptWord + " and press Enter. Anything else ends here: ", acceptWord},
	} {
		if a, err := p.ask(ctx, q.text); err != nil {
			return err
		} else if a != q.word || id == "" {
			p.o.Console.Say("It ends here. The connector had already connected to that account and read the list of its chats; nothing of it is kept.")
			return errWrong
		}
	}
	p.r.AccountSaid = true
	return nil
}

// plainName is a name without anything a terminal would act on.
func plainName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

// importing measures the child while the history import runs, until its last chat is read, or it stands still.
func (p *run) importing(ctx context.Context) error {
	if !p.r.PINAccepted {
		return nil
	}
	p.o.Console.Say("Reading the past chats, for at most " + p.o.ImportMax.String() + ". Nothing to do for you.")
	start := time.Now()
	moved, pages := start, 0
	p.until(ctx, p.o.ImportMax, func() bool {
		now := 0
		p.sights.get(func(s *sights) { now = s.bpages })
		if now > pages {
			moved, pages = time.Now(), now
		}
		// With no encrypted chat there is no page at all.
		p.crm.get(func(c *crm) { p.r.ImportDone = c.n.Pages > 0 && c.n.ChatsRead == c.n.Chats })
		return p.r.ImportDone || time.Since(moved) > p.o.ImportStall || pages == 0 && time.Since(start) > p.o.WaitFor
	})
	if p.importMeter != nil {
		p.r.Importing = p.importMeter.read()
		p.importMeter = nil
	}
	p.sights.get(func(s *sights) { p.r.ImportPages = s.bpages })
	p.r.ImportReadable, p.r.ImportBad = p.sights.readable()
	p.counts()
	if err := p.ended(ctx); err != nil {
		return err
	}
	if !p.r.ImportDone {
		p.o.Console.Say("The past chats were not read to their end. The proof goes on without.")
	}
	return nil
}

// meter samples the child's resident memory and CPU time until it is read.
type meter struct {
	stop chan struct{}
	load chan Load
}

func (p *run) meter(every time.Duration) *meter {
	m := &meter{make(chan struct{}), make(chan Load, 1)}
	p.mu.Lock()
	kid := p.child
	p.mu.Unlock()
	if kid == nil {
		m.load <- Load{}
		return m
	}
	pid := strconv.Itoa(kid.cmd.Process.Pid)
	go func() {
		var l Load
		defer func() {
			_ = recover()
			m.load <- l
		}()
		start := time.Now()
		_, cpu0, _ := usage(pid)
		var sum, peak float64
		n, cpu := 0, cpu0
		for going := true; going; {
			if rss, c, err := usage(pid); err == nil {
				sum, n, cpu = sum+rss, n+1, c
				peak = max(peak, rss)
			}
			select {
			case <-m.stop:
				going = false
			case <-time.After(every):
			}
		}
		spent := time.Since(start).Seconds()
		if n == 0 || spent == 0 {
			return
		}
		round := func(v float64) float64 { return float64(int(v*10+0.5)) / 10 }
		l = Load{Seconds: int(spent + 0.5), MeanMiB: round(sum / float64(n)), PeakMiB: round(peak), CPUPercent: round((cpu - cpu0) / spent * 100), Samples: n}
	}()
	return m
}

// endMeter ends the measuring of the import that is not read.
func (p *run) endMeter() {
	if p.importMeter != nil {
		p.importMeter.read()
		p.importMeter = nil
	}
}

func (m *meter) read() Load {
	close(m.stop)
	return <-m.load
}

// measure samples until done or the wait is over.
func (p *run) measure(ctx context.Context, wait time.Duration, done func() bool) Load {
	m := p.meter(p.o.Poll)
	p.until(ctx, wait, done)
	return m.read()
}

// usage is a process's resident MiB and CPU seconds, as ps says.
func usage(pid string) (mib, cpu float64, err error) {
	out, err := exec.Command("/bin/ps", "-o", "rss=,time=", "-p", pid).Output()
	if err != nil {
		return 0, 0, err
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return 0, 0, errors.New("proof: ps")
	}
	kib, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, 0, err
	}
	cpu, err = clock(f[1])
	return kib / 1024, cpu, err
}

// clock reads ps's [[days-]hours:]minutes:seconds.
func clock(s string) (float64, error) {
	days := 0.0
	if d, rest, ok := strings.Cut(s, "-"); ok {
		v, err := strconv.ParseFloat(d, 64)
		if err != nil {
			return 0, err
		}
		days, s = v, rest
	}
	total := 0.0
	for _, part := range strings.Split(s, ":") {
		v, err := strconv.ParseFloat(part, 64)
		if err != nil {
			return 0, err
		}
		total = total*60 + v
	}
	return days*86400 + total, nil
}
