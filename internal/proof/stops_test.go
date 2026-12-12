package proof

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// The findings of the second reviews (of 95df3ee2): security A to E, code review R1 to R10. The errors of the libraries
// themselves are in internal/meta/stops_test.go.

// slow is a provider whose connect takes until the test lets it, or its context ends.
type slow struct {
	*fake.Fake
	mu      sync.Mutex
	in, out chan struct{}
	up      bool
}

func (s *slow) Connect(ctx context.Context) error {
	close(s.in)
	select {
	case <-s.out:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	s.up = true
	s.mu.Unlock()
	return nil
}

func (s *slow) Close() { s.mu.Lock(); s.up = false; s.mu.Unlock() }

func (s *slow) open() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.up }

// D: a stop during a connect ends it. When it came up all the same, it is closed and nobody is told that it is up.
func TestAStopDuringAConnectEndsIt(t *testing.T) {
	t.Parallel()
	for _, late := range []bool{false, true} {
		s := &slow{Fake: fake.New(nil), in: make(chan struct{}), out: make(chan struct{})}
		w := observe(s, newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
		done := make(chan error, 1)
		go func() { done <- w.Connect(context.Background()) }()
		<-s.in
		if late {
			w.mu.Lock()
			w.why = "rate_limited" // the gate shuts at the moment it comes up
			w.mu.Unlock()
			close(s.out)
		} else {
			w.heard(&provider.LoginError{Code: provider.ErrCodeRateLimited})
		}
		if err := <-done; err == nil || s.open() {
			t.Fatalf("late %v: %v, still connected %v", late, err, s.open())
		}
	}
	// A connection that is up lives on until a stop, and a second connect ends what was left of the first.
	s := &ctxProvider{Fake: fake.New(nil)}
	w := observe(s, newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
	_ = w.Connect(context.Background())
	first := s.ctx
	if first.Err() != nil {
		t.Fatal("it ended by itself")
	}
	_ = w.Connect(context.Background())
	if first.Err() == nil || s.ctx.Err() != nil {
		t.Fatal("the first one's context lives on, or the second one's does not")
	}
	w.stop("check_needed")
	if s.ctx.Err() == nil {
		t.Fatal("a stop does not end what is open")
	}
}

type ctxProvider struct {
	*fake.Fake
	ctx context.Context
}

func (c *ctxProvider) Connect(ctx context.Context) error { c.ctx = ctx; return nil }

// B: the child ends its own new connections, without its parent.
func TestTheChildKeepsItsOwnCaps(t *testing.T) {
	t.Parallel()
	for what, n := range map[string]int{"socket_down": mostDowns, "e2ee_down": mostBreaks} {
		w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
		for range n {
			w.told(what, "")
		}
		if w.closedGate() {
			t.Fatal(what, "too early")
		}
		if w.told(what, ""); !w.closedGate() || w.why != connectFailed {
			t.Fatal(what, w.why)
		}
	}
	w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
	for range mostDowns {
		w.told("socket_down", "")
	}
	w.told("socket", "")
	if w.told("socket_down", ""); w.closedGate() {
		t.Fatal("a connection that came up starts the count again")
	}
	for range mostReconnects {
		w.look(provider.Event{Kind: provider.EventReconnect})
	}
	if w.closedGate() {
		t.Fatal("too early")
	}
	if w.look(provider.Event{Kind: provider.EventReconnect}); w.why != connectFailed {
		t.Fatal(w.why)
	}
	// What Facebook says then is said all the same, and not the other way round.
	var out strings.Builder
	w.o = newObserver(&out, random(32), newTexts("k7q"))
	w.stop("rate_limited")
	w.stop(connectFailed)
	w.stop("check_needed")
	if w.why != "rate_limited" || strings.Count(out.String(), `"k":"stop"`) != 1 {
		t.Fatal(w.why, out.String())
	}
	s := newSights()
	for _, why := range []string{connectFailed, "rate_limited", connectFailed, "check_needed"} {
		s.add(sight{K: "stop", Row: why})
	}
	if s.stopped != "rate_limited" {
		t.Fatal(s.stopped)
	}
}

// The rest of code review: a stop while a question stands is said at once, and ends the run without an Enter.
func TestAStopAtAQuestionIsSaidAtOnce(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("look", "voices")
	ended := make(chan struct{})
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "voice message (hold") {
			put(o.markers, "queue", metaEvent{Op: "stop"})
			<-ended
			return "", true
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	s := o.shown()
	close(ended)
	if err != nil || r.Ended != "stopped_by_facebook" || !r.FolderDeleted || !strings.Contains(s, "Facebook stopped the session: check_needed") || !strings.HasSuffix(strings.TrimSpace(s), lastLine) {
		t.Fatalf("%v %s\n%s", err, r.Ended, s)
	}
}

// R2, C and the ticket (T:197): the first 401 of a run is the connector's one reconnect, and the restart it came at is not
// counted. The second stops the run, whatever came up in between, and nothing is asked for after it.
func TestTheSecond401StopsTheRun(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2} {
		o, opts, _ := start(t)
		opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = steps("restores", "closing"), 4, 1, 20*time.Second
		opts.Console = &sayHook{o, func(text string) {
			if strings.HasPrefix(text, "Restart 1 ") || n == 2 && strings.HasPrefix(text, "Restart 3 ") {
				put(o.markers, "todo401", metaEvent{})
			}
		}}
		r, err := Run(context.Background(), opts)
		if err != nil || len(list(o.markers, "out")) != n || r.Refused != n || r.Reconnects != n {
			t.Fatalf("%d: %v out %d refused %d reconnects %d\n%s", n, err, len(list(o.markers, "out")), r.Refused, r.Reconnects, r.Summary())
		}
		if n == 1 {
			if r.Ended != "finished" || r.NotCounted != 1 || r.Kills != 4 || r.KillsConnected != 4 || find(t, r, "not_stopped").Verdict != Pass {
				t.Fatalf("one: %s %d %d of %d", r.Ended, r.NotCounted, r.KillsConnected, r.Kills)
			}
			continue
		}
		connects := len(list(o.markers, "connects"))
		if r.Ended != "stopped_by_facebook" || r.NeedsPerson["signed_out"] != 1 || find(t, r, "not_stopped").Verdict != Fail || r.Result != "fail" || r.KillsConnected != r.Kills {
			t.Fatalf("two: %s %v", r.Ended, r.NeedsPerson)
		}
		time.Sleep(300 * time.Millisecond)
		if len(list(o.markers, "connects")) != connects {
			t.Fatal("it connected after the second one")
		}
	}
	s := newSights()
	if s.add(sight{K: "e2ee_refused"}); s.stopped != "" {
		t.Fatal(s.stopped)
	}
	s.process()
	s.add(sight{K: "e2ee"})
	if s.add(sight{K: "e2ee_refused"}); s.stopped != "signed_out" {
		t.Fatal(s.stopped)
	}
	// The child knows how many came before it was started, and shuts its own gate.
	w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 1, nil)
	if w.told("e2ee_refused", ""); w.why != "signed_out" {
		t.Fatal(w.why)
	}
	w = observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
	w.told("e2ee_refused", "")
	w.told("e2ee", "")
	if w.closedGate() {
		t.Fatal("the first one is the connector's to answer")
	}
	if w.told("e2ee_refused", ""); w.why != "signed_out" {
		t.Fatal(w.why)
	}
}

// 402 and what the adapter says of a stop that nobody waited for: at once, with nothing after it.
func TestABanOrALimitStopsAtOnce(t *testing.T) {
	t.Parallel()
	for what, x := range map[string]struct{ id, why string }{"e2ee_ban": {"", "blocked"}, "stopped": {"signed_out", "signed_out"}} {
		w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
		if w.told(what, x.id); w.why != x.why {
			t.Fatal(what, w.why)
		}
	}
	w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
	if w.look(provider.Event{Kind: provider.EventWait}); w.why != "rate_limited" {
		t.Fatal(w.why)
	}
}

// R9: Ctrl-C between a kill and its connection has shown nothing of that restart, and fails nothing.
func TestCtrlCInTheMiddleOfARestartFailsNothing(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.Restores, opts.SyncStops, opts.GapMax = steps("restores"), 5, 1, 2*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command, armed, kids := opts.Command, false, 0
	opts.Command = func() *exec.Cmd {
		if armed {
			if kids++; kids == 3 {
				cancel()
			}
		}
		return command()
	}
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Press Enter to begin") {
			armed = true
		}
		return "", false
	}
	r, _ := Run(ctx, opts)
	if r.Ended != "interrupted" || r.Kills != 2 || r.KillsConnected != 2 {
		t.Fatalf("%s %d of %d", r.Ended, r.KillsConnected, r.Kills)
	}
	for _, id := range []string{"restores_kill", "sync_answers", "restarts_arrived_encrypted", "restarts_arrived_unencrypted"} {
		if c := find(t, r, id); c.Verdict == Fail {
			t.Error(id, c.Why)
		}
	}
	if strings.Contains(r.headline(), "goes back to dev") {
		t.Error(r.Summary())
	}
}

// Code review: a connector that crashed is neither a kill nor one that ended by itself after a SIGTERM.
func TestACrashIsNoKillAndNoEnd(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	for _, x := range []struct {
		script string
		sig    os.Signal
		obeyed bool
	}{
		{"trap 'exit 2' TERM; echo r; while :; do sleep 0.01; done", syscall.SIGTERM, false},
		{"trap 'exit 0' TERM; echo r; while :; do sleep 0.01; done", syscall.SIGTERM, true},
		{"echo r; while :; do sleep 0.01; done", syscall.SIGKILL, true},
		{"echo r; exit 2", syscall.SIGKILL, false},
		{"echo r; kill -SEGV $$", syscall.SIGKILL, false},
	} {
		p := stub(t, opts, func(string, string) string { return "{}" })
		cmd := exec.Command("/bin/sh", "-c", x.script)
		out, _ := cmd.StdoutPipe()
		_ = cmd.Start()
		_, _ = out.Read(make([]byte, 2))
		if !x.obeyed && x.sig == syscall.SIGKILL {
			time.Sleep(200 * time.Millisecond) // it has ended, and nobody has read that yet
		}
		k := &child{cmd: cmd, exited: make(chan struct{})}
		p.child = k
		go func() {
			time.Sleep(20 * time.Millisecond)
			_ = cmd.Wait()
			close(k.exited)
		}()
		if got := p.stop(x.sig); got != x.obeyed || p.died == x.obeyed {
			t.Errorf("%q: %v, died %v, %v", x.script, got, p.died, cmd.ProcessState)
		}
	}
}

// A: Facebook refused the PIN's request with no word of the PIN. It is not asked for again.
func TestAPINThatIsRefusedEndsTheStep(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.defaults()
	var p *run
	p = stub(t, opts, func(method, path string) string {
		if method == "POST" {
			p.sights.add(sight{K: "pin_refused"})
			return `{"state":"connected_pin","error":"unreachable","account":{"id":"1000","name":"x"}}`
		}
		return `{"state":"connected_pin","account":{"id":"1000","name":"x"}}`
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = p.signIn(ctx, "t")
	if o.pins != 1 || p.importMeter != nil {
		t.Fatal(o.pins, p.importMeter != nil)
	}
	var out strings.Builder
	w := observe(refusing{fake.New(nil), provider.ErrPINRefused}, newObserver(&out, random(32), newTexts("k7q")), 0, nil)
	if _, _ = w.History().SubmitPIN(ctx, "1"); w.closedGate() || !strings.Contains(out.String(), "pin_refused") {
		t.Fatal(w.why, out.String())
	}
}

// Can wait 4: nothing in the account's name is acted on by the terminal, and two accounts of one name differ.
func TestTheNameIsPlain(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.defaults()
	p := stub(t, opts, func(string, string) string { return "{}" })
	_ = p.confirm(context.Background(), map[string]any{"account": map[string]any{"id": "100000000004321", "name": "Ana\x1b[2J\r\nFacebook"}})
	if s := o.shown(); !strings.Contains(s, "Ana[2JFacebook (its number ends with 4321).") || strings.ContainsAny(s, "\x1b\r") {
		t.Fatalf("%q", s)
	}
}

// Can wait 5 and 6, and code review: no proxy of the shell's, a crash after the steps, and a pipe that is not read any more.
func TestTheOtherWaysItCanGoWrong(t *testing.T) {
	// Not parallel: it looks at the process's own environment.
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY"} {
		t.Setenv(name, "http://127.0.0.1:1")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	if err := Child(config(t, childConfig{Dir: dir, CRM: "http://127.0.0.1:1", Word: "k7q"}), &strings.Builder{}, noProvider); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HTTPS_PROXY")+os.Getenv("https_proxy")+os.Getenv("ALL_PROXY") != "" {
		t.Fatal("the shell's proxy is used")
	}
	o, opts, _ := start(t)
	opts.only = steps("after")
	opts.Console = &sayHook{o, func(text string) {
		if strings.Contains(text, "The connector is off. Waiting") {
			panic(cText)
		}
	}}
	o.fault("active")
	opts.only["look"] = true
	r, err := Run(context.Background(), opts)
	if err == nil || r.Ended != "failed" || r.Reason != "crash" || !strings.HasSuffix(strings.TrimSpace(o.shown()), lastLine) || !r.FolderDeleted {
		t.Fatalf("%v %s %s", err, r.Ended, r.Reason)
	}
	p := newRun(opts, newReport())
	p.deaf = true
	var why reason
	if err := p.ended(context.Background()); !errors.As(err, &why) || why != "crash" {
		t.Fatal(err)
	}
}

// R7: a text that comes shows nothing of the time before when a connection was down, lost or opened since he began to watch.
func TestATextThatComesWithAnotherConnectionShowsNothing(t *testing.T) {
	t.Parallel()
	for op, at := range map[string][]string{
		"down":      {"Turn on Active Status", "Press Enter to answer it from here", "were Messenger and Facebook closed"},
		"reconnect": {"It shows that the connector was connected all the time"},
		"e2eebreak": {"Was the tested account shown as active"},
		"flap":      {"did a Seen mark ("},
	} {
		o, opts, _ := start(t)
		opts.only = steps("look", "send", "closing")
		o.on = func(text string) (string, bool) {
			for _, s := range at {
				if strings.Contains(text, s) {
					before := len(list(o.markers, "connects"))
					put(o.markers, "queue", metaEvent{Op: op})
					for end := time.Now().Add(5 * time.Second); op == "reconnect" && len(list(o.markers, "connects")) == before && time.Now().Before(end); {
						time.Sleep(5 * time.Millisecond)
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			return "", false
		}
		r, err := Run(context.Background(), opts)
		if err != nil || len(r.Owner.Watched) != 3 {
			t.Fatalf("%s: %v %s", op, err, r.JSON())
		}
		for _, w := range r.Owner.Watched {
			if w.Live {
				t.Errorf("%s, %s: counted as connected all the time", op, w.When)
			}
		}
		for _, id := range []string{"no_seen_mark", "no_typing", "not_active"} {
			if c := find(t, r, id); c.Verdict != NotObserved || c.Why != whyNotLive {
				t.Errorf("%s: %s %s", op, id, c.Why)
			}
		}
	}
}

// k: what comes on another connection than the one that was open when it was deleted does not count.
func TestADeletionsPushIsOnTheSameConnection(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"FOR YOU only", "send this text"} {
		o, opts, _ := start(t)
		opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = steps("changes", "restores", "closing"), 1, 1, 5*time.Second
		armed := false
		o.on = func(text string) (string, bool) {
			armed = armed || strings.Contains(text, "FOR YOU only")
			if armed && strings.Contains(text, when) {
				put(o.markers, "queue", metaEvent{Op: "flap"})
				put(o.markers, "queue", metaEvent{Op: "e2eebreak"})
				time.Sleep(100 * time.Millisecond)
			}
			if strings.Contains(text, "Turn on disappearing") {
				armed = false
			}
			return "", false
		}
		r, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"delete_for_you_encrypted", "delete_for_you_unencrypted"} {
			if c := find(t, r, id); c.Verdict != NotObserved || c.Why != whyNoPush {
				t.Errorf("%s at %q: %s %+v", id, when, c.Why, r.DeleteForYou)
			}
		}
	}
}

// After two sign-ins there are two to remove, and it is said.
func TestTwoSignInsAreSaid(t *testing.T) {
	t.Parallel()
	for _, two := range []bool{false, true} {
		o, opts, _ := start(t)
		opts.only = steps("after")
		if !two {
			o.on = func(text string) (string, bool) { return "", strings.Contains(text, "One more sign-in") }
		}
		r, err := Run(context.Background(), opts)
		if err != nil || r.SignIns != map[bool]int{true: 2, false: 1}[two] || strings.Contains(o.shown(), "THERE WERE 2 SIGN-INS") != two {
			t.Fatalf("%v %d\n%s", err, r.SignIns, o.shown())
		}
	}
}

// R8: the last number is asked for until it fits what came, what is refused is refused with a reason, and a number that did
// not come counts as sent unless a typed word says that the other account does not show it.
func TestATypingMistakeFailsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, x := range []struct {
		came    []int
		answers []string
		last    int
		slips   int
		said    string
	}{
		{[]int{1, 2, 3}, []string{"1003"}, 3, 0, ""},
		{[]int{1, 2, 3}, []string{"1002", "1003"}, 3, 0, "1003 came too"},
		{[]int{1, 2, 900}, []string{"1003", "slip", "1003"}, 3, 1, "1900 came too"},
		{[]int{1, 2, 900, 950}, []string{"1002", "slip", "slip"}, 2, 2, "1950 came too"},
		{[]int{1, 2}, []string{"1005", "1002"}, 2, 0, "higher than any that came"},
		{[]int{1, 2}, []string{"1005", "1005"}, 5, 0, "higher than any that came"},
		{[]int{1, 2}, []string{"2002", "x", "3", "slip", "1002"}, 2, 0, "They go from 1001 to 1999"},
		{nil, []string{"0"}, 0, 0, ""},
		{nil, []string{"1000"}, 0, 0, ""},
	} {
		o, opts, _ := start(t)
		opts.defaults()
		p := stub(t, opts, func(string, string) string { return "{}" })
		for _, n := range x.came {
			p.crm.numbers[0][n] = &numbered{}
		}
		asked := 0
		o.on = func(string) (string, bool) { asked++; return x.answers[min(asked, len(x.answers))-1], true }
		n, err := p.lastNumber(ctx, 0)
		if err != nil || n != x.last || p.r.Slips != x.slips || asked != len(x.answers) && x.slips == 0 || !strings.Contains(o.shown(), x.said) {
			t.Errorf("%v %v: %d, %d slips, %d asked, %v\n%s", x.came, x.answers, n, p.r.Slips, asked, err, o.shown())
		}
	}
	o, opts, _ := start(t)
	opts.defaults()
	p := stub(t, opts, func(string, string) string { return "{}" })
	for n := range 40 {
		p.crm.numbers[0][n+1] = &numbered{}
	}
	delete(p.crm.numbers[0], 5)
	delete(p.crm.numbers[0], 7)
	delete(p.crm.numbers[0], 9)
	p.crm.elsewhere[1009] = true
	o.on = func(text string) (string, bool) {
		return map[bool]string{true: "not sent", false: "sent"}[strings.Contains(text, "1009")], true
	}
	if gone := p.crm.gaps(0, 40); len(gone) != 3 || gone[0] != 5 || gone[1] != 7 || gone[2] != 9 {
		t.Fatal(gone)
	}
	if n, err := p.neverSent(ctx, 0, p.crm.gaps(0, 40), 1000); err != nil || n != 1 || !strings.Contains(o.shown(), p.text(1007)+" did not come") || !strings.Contains(o.shown(), p.text(1009)+" did not come in an end-to-end encrypted chat. It came in the other kind of chat.") {
		t.Fatal(n, err, o.shown())
	}
	asked := 0
	o.on = func(string) (string, bool) { asked++; return "not sent", true }
	if n, _ := p.neverSent(ctx, 0, make([]int, mostAsked+1), 1000); n != 0 || asked != 0 {
		t.Fatal("that many are no slips", n, asked)
	}
	r := perfect()
	r.RestoreSentEncrypted, r.RestoreGotEncrypted = 150-1, 149 // one of 150 was never sent
	if c := find(t, r, "restarts_arrived_encrypted"); c.Verdict != Pass {
		t.Fatal(c.Why)
	}
}

// k: in an encrypted chat the message has to come on the very encrypted connection, whatever comes on the other one.
func TestADeletionsMessageIsOnTheSameEncryptedConnection(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = steps("changes", "restores", "closing"), 1, 1, 8*time.Second
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "FOR YOU only") {
			o.later(0, func() {
				put(o.markers, "queue", metaEvent{Op: "bump"}) // pushed on Lightspeed, on the connection that was open
				time.Sleep(50 * time.Millisecond)
				put(o.markers, "queue", metaEvent{Op: "e2eebreak"})
			})
		}
		return "", false
	}
	opts.WatchFor = 400 * time.Millisecond
	r, err := Run(context.Background(), opts)
	if err != nil || r.DeleteForYou[0].Secret || find(t, r, "delete_for_you_encrypted").Verdict != NotObserved {
		t.Fatalf("%v %+v", err, r.DeleteForYou)
	}
	// Both at once: the one does not stand for the other.
	s := newSights()
	s.process()
	for _, k := range []string{"socket", "e2ee"} {
		s.add(sight{K: k})
	}
	before, _, lives, secrets := s.link()
	s.add(sight{K: "live"})
	if now, _, l, x := s.link(); now != before || l != lives+1 || x != secrets {
		t.Fatal(now, l, x)
	}
	s.add(sight{K: "push", M: "a", Plain: true})
	s.add(sight{K: "push", M: "b"})
	if _, _, _, x := s.link(); x != secrets+1 {
		t.Fatal(x)
	}
}

// A connector whose port is not known yet is asked for nothing: the port of the one before may be somebody else's.
func TestNothingGoesToAnOldPort(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	calls := 0
	p := stub(t, opts, func(string, string) string { calls++; return "{}" })
	p.port = 0
	if _, err := p.call(context.Background(), "GET", "", nil); err == nil || calls != 0 {
		t.Fatal(err, calls)
	}
}

// Code review: a copy of the backup that cannot be decrypted when it is read again counts, also of a message that was pushed.
func TestABadRereadCounts(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	p := stub(t, opts, func(string, string) string { return "{}" })
	*p.r = *perfect()
	p.sights.add(sight{K: "push", M: "a", R: "ra", T: "t"})
	p.sights.add(sight{K: "backup", M: "a", R: "ra", T: "t", Bad: true})
	if p.counts(); p.r.BackupBad != 1 || find(t, p.r, "restores_readable").Verdict != Fail {
		t.Fatal(p.r.BackupBad)
	}
}

// Code item 3: the connector's own resets of the encrypted connection while the vault refuses are no breaks; the same
// breaks are counted once the refusal is over.
func TestBreaksDuringARefusalAreNotCounted(t *testing.T) {
	t.Parallel()
	var now atomic.Bool
	now.Store(true)
	w := observe(fake.New(nil), newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, now.Load)
	for range 3 * mostBreaks {
		w.told("e2ee_down", "")
	}
	if w.closedGate() || w.breaks != 0 {
		t.Fatal("counted during the refusal:", w.breaks, w.why)
	}
	now.Store(false)
	for range mostBreaks {
		w.told("e2ee_down", "")
	}
	if w.closedGate() {
		t.Fatal("too early")
	}
	if w.told("e2ee_down", ""); w.why != connectFailed {
		t.Fatal(w.why)
	}
}
