package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Where the proof differed from the signed criterion 27. The verdicts themselves are in checks_test.go.

// a, "A run that was stopped": a check, a disabled account, signed out or a limit in any answer shuts the gate. A wrong
// password, a wrong PIN and an unreachable Facebook do not.
func TestWhateverStopsARunShutsTheGate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for code, why := range map[provider.LoginErrorCode]string{provider.ErrCodeRateLimited: "rate_limited", provider.ErrCodeCheckpoint: "check_needed", provider.ErrCodeChallenge: "check_needed", provider.ErrCodeAccountSuspended: "blocked", provider.ErrCodeTokenInvalidated: "signed_out",
		provider.ErrCodeInvalidUsername: "", provider.ErrCodeUnknown: "", provider.ErrCodeAFADStopped: "", provider.ErrCodeHistoryPINLimit: ""} {
		for name, call := range map[string]func(*observed) error{
			"login": func(w *observed) error {
				_, err := w.Login(ctx, provider.LoginInput{Kind: provider.InputPassword})
				return err
			},
			"send":     func(w *observed) error { _, err := w.Send(ctx, "1", "x"); return err },
			"download": func(w *observed) error { _, _, err := w.Download(ctx, provider.MediaRef{ID: "1"}); return err },
			"read on":  func(w *observed) error { _, err := w.readOn(ctx, provider.FolderInbox); return err },
			"backup":   func(w *observed) error { return w.History().HasBackup(ctx) },
			"pin":      func(w *observed) error { _, err := w.History().SubmitPIN(ctx, "111111"); return err },
			"threads":  func(w *observed) error { _, err := w.History().Threads(ctx); return err },
			"page":     func(w *observed) error { _, err := w.History().FetchPage(ctx, provider.PageRequest{}); return err },
		} {
			var out strings.Builder
			p := refusing{fake.New(nil), &provider.LoginError{Code: code}}
			w := observe(p, newObserver(&out, random(32), newTexts("k7q")), 0, nil)
			if err := call(w); !errors.Is(err, p.err) {
				t.Errorf("%s: %v", name, err)
			}
			if w.closedGate() != (why != "") || why != "" && !strings.Contains(out.String(), `"k":"stop","w":"`+why+`"`) {
				t.Errorf("%s %s: %v %s", name, code, w.closedGate(), out.String())
			}
		}
	}
}

type refusing struct {
	*fake.Fake
	err error
}

func (r refusing) Login(context.Context, provider.LoginInput) (provider.LoginStep, error) {
	return provider.LoginStep{}, r.err
}
func (r refusing) Send(context.Context, string, string) (provider.SendResult, error) {
	return provider.SendResult{}, r.err
}
func (r refusing) Download(context.Context, provider.MediaRef) ([]byte, string, error) {
	return nil, "", r.err
}
func (r refusing) ReadOn(context.Context, provider.Folder) (provider.Reading, error) {
	return provider.Reading{Asked: true}, r.err
}
func (r refusing) History() provider.History { return refusingHistory{r.Fake.History(), r.err} }

type refusingHistory struct {
	provider.History
	err error
}

func (r refusingHistory) HasBackup(context.Context) error { return r.err }
func (r refusingHistory) SubmitPIN(context.Context, string) (provider.PINResult, error) {
	return provider.PINResult{}, r.err
}
func (r refusingHistory) Threads(context.Context) ([]provider.Thread, error) { return nil, r.err }
func (r refusingHistory) FetchPage(context.Context, provider.PageRequest) (provider.HistoryPage, error) {
	return provider.HistoryPage{}, r.err
}

// a: the answer of a sign-in step that stops a run ends it there. Nothing is asked for again, the PIN neither.
func TestALimitInTheSignInEndsTheRun(t *testing.T) {
	t.Parallel()
	for _, code := range stopCodes {
		for _, state := range []string{"connected_pin", "waiting_code", "closed"} {
			o, opts, _ := start(t)
			opts.defaults()
			posts := 0
			p := stub(t, opts, func(method, _ string) string {
				if method == http.MethodPost {
					posts++
				}
				return fmt.Sprintf(`{"state":%q,"error":%q,"account":{"id":"1","name":"x"}}`, state, code)
			})
			err := p.signIn(context.Background(), "t")
			if !errors.Is(err, errStopped) || posts != 0 || o.pins != 0 || p.stopped() != code {
				t.Errorf("%s %s: %v posts %d %s", state, code, err, posts, p.stopped())
			}
		}
	}
}

// Ctrl-C after a check: the run is one that Facebook stopped, and says so first.
func TestCtrlCAfterACheckIsAStoppedRun(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	never := make(chan struct{})
	defer close(never)
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "send the tested account a voice") {
			put(o.markers, "queue", metaEvent{Op: "stop"})
			time.Sleep(400 * time.Millisecond)
			cancel()
			<-never
		}
		return "", false
	}
	opts.only = steps("look", "voices")
	r, _ := Run(ctx, opts)
	if r.judge(); r.Ended != "stopped_by_facebook" || r.Result != "fail" || r.NeedsPerson["check_needed"] != 1 || !strings.HasPrefix(strings.TrimSpace(r.Summary()), "FACEBOOK STOPPED") {
		t.Fatalf("%s %s", r.Ended, r.JSON())
	}
	for _, c := range r.Checks {
		if c.Verdict == Pass {
			t.Errorf("%s passes", c.ID)
		}
	}
}

// A check in the one more sign-in stops the run as well, and a connector that dies in it fails it.
func TestAStopInTheSecondSignInStopsTheRun(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("after")
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "One more sign-in") {
			o.fault("firstconnect")
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if r.judge(); err != nil || r.Ended != "stopped_by_facebook" || r.Result != "fail" || r.NeedsPerson["check_needed"] != 1 || find(t, r, "listed").Verdict == Pass {
		t.Fatalf("%v %s", err, r.JSON())
	}
	var kid *exec.Cmd
	o, opts, _ = start(t)
	opts.only = steps("after")
	command := opts.Command
	opts.Command = func() *exec.Cmd { kid = command(); return kid }
	o.on = func(text string) (string, bool) {
		if o.again && strings.Contains(text, "Approve the sign-in") {
			_ = kid.Process.Kill()
			time.Sleep(100 * time.Millisecond)
		}
		return "", false
	}
	r, err = Run(context.Background(), opts)
	if r.judge(); err != nil || r.Ended != "connector_died" || r.Deaths != 1 || find(t, r, "connector_alive").Verdict != Fail {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// A limit in the answer to a page of d2 is a stopped run: no further page is asked for.
func TestALimitWhileReadingOnEndsTheRun(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("readlimit")
	opts.only = steps("reading", "refusals")
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "stopped_by_facebook" || r.NeedsPerson["rate_limited"] != 1 || len(list(o.markers, "pages")) != 1 || r.RefusedEncrypted.Outcome != NotRun {
		t.Fatalf("%v pages %d %s", err, len(list(o.markers, "pages")), r.JSON())
	}
}

// b: a step of a sign-in after a restart is seen where it is sent, whatever the connector says of its state.
func TestASignInStepAfterARestartIsSeen(t *testing.T) {
	t.Parallel()
	var out strings.Builder
	w := observe(fake.New(nil), newObserver(&out, random(32), newTexts("k7q")), 0, nil)
	_, _ = w.Login(context.Background(), provider.LoginInput{Kind: provider.InputPassword, Password: cPass})
	_, _ = w.Login(context.Background(), provider.LoginInput{Kind: provider.InputWait})
	if strings.Count(out.String(), `"k":"login"`) != 1 || strings.Contains(out.String(), cPass) {
		t.Fatal(out.String())
	}
	_, opts, _ := start(t)
	opts.defaults()
	p := stub(t, opts, func(string, string) string { return "{}" })
	*p.r = *perfect()
	for range 3 {
		p.sights.add(sight{K: "login"}) // the sign-in's own
	}
	if p.counts(); p.r.NewSignIns != 0 {
		t.Fatal("during the sign-in every step is the sign-in's own")
	}
	p.child = nil
	opts.Command = func() *exec.Cmd { return exec.Command("/usr/bin/false") }
	p.o.Command = opts.Command
	_ = p.spawn(context.Background())
	p.counts()
	if p.r.NewSignIns != 0 {
		t.Fatal("the sign-in's own steps were counted")
	}
	p.sights.add(sight{K: "login"})
	p.counts()
	if p.r.NewSignIns != 1 || find(t, p.r, "restores_kill").Verdict != Fail {
		t.Fatal(p.r.NewSignIns)
	}
}

// b: an undecryptable message counts where Facebook sends it, also when it is never delivered.
func TestAnUndecryptableMessageIsSeenWhereItIsSent(t *testing.T) {
	s := newSights()
	s.add(sight{K: "push", M: "a", Bad: true})
	s.add(sight{K: "push", M: "a", Bad: true})
	s.add(sight{K: "page", M: "b", Bad: true})
	s.add(sight{K: "backup", M: "c", Bad: true}) // of the import, counted there
	s.add(sight{K: "push", M: "d"})
	if got := s.now().bad; got != 2 {
		t.Fatal(got)
	}
}

// c: a late arrival of what was sent before the last stop is nothing that was on the way in this window.
func TestALateArrivalDoesNotCoverAWindow(t *testing.T) {
	c := newCRM("s", "t", newTexts("k7q"))
	stop := time.Now()
	c.numbers[0][1] = &numbered{sentAt: stop.Add(-time.Minute).UnixMilli(), at: stop.Add(time.Second)}
	if c.since(0, stop, stop) {
		t.Fatal("it was sent before")
	}
	c.numbers[0][2] = &numbered{sentAt: stop.Add(time.Second).UnixMilli(), at: stop.Add(2 * time.Second)}
	if !c.since(0, stop, stop) || c.since(1, stop, stop) || c.highest(0) != 2 || c.highest(1) != 0 {
		t.Fatal("one was sent and came in it")
	}
}

// d: what came is counted by the way it came first.
func TestEachTextIsCountedByTheWayItCameFirst(t *testing.T) {
	s := newSights()
	for _, x := range []sight{
		{K: "load", M: "a", T: "t"}, {K: "push", M: "a", Code: 3001},
		{K: "gap", M: "b", T: "t"}, {K: "push", M: "b", Code: 3002}, {K: "load", M: "b", T: "t"}, // fetched before another load had it
		{K: "pushed", M: "c", T: "t"}, {K: "gap", M: "c", T: "t"}, {K: "push", M: "c", Code: 3003}, // handed over before it was fetched
		{K: "push", M: "d", Code: 3004},                           // nobody knows how
		{K: "gap", M: "e", T: "t"}, {K: "push", M: "e", Code: 99}, // none of these
		{K: "gap", M: "f", T: "t"}, {K: "push", M: "f", Code: 3005}, // of somebody else
	} {
		s.add(x)
	}
	if load, push, gap := s.ways(3001, 3005, func(n int) bool { return n != 3005 }); load != 1 || push != 1 || gap != 1 {
		t.Fatal(load, push, gap)
	}
	if x := (&observer{key: random(32)}).told("gap", cPeer+":mid.x"); x.K != "gap" || x.M == "" || x.T == "" || x.M == x.T || x.Code != 0 || strings.Contains(x.M+x.T, cPeer) {
		t.Fatalf("%+v", x)
	}
}

// e: only a push on an encrypted connection that was opened after the refusal shows that Facebook sent it again.
func TestAnEncryptedTextComesAgainOnANewConnection(t *testing.T) {
	push := sight{K: "push", M: "a", Code: 7}
	for _, x := range []struct {
		name  string
		after []sight
		want  bool
	}{
		{"on the open connection", []sight{push}, false},
		{"on the open connection, which is renewed later", []sight{push, {K: "e2ee_down"}, {K: "e2ee"}}, false},
		{"on a connection that did not come up", []sight{{K: "e2ee_down"}, push}, false},
		{"on a new one", []sight{{K: "e2ee_down"}, {K: "e2ee"}, push}, true},
		{"on a new one, which is told after it", []sight{{K: "e2ee_down"}, push, {K: "e2ee"}}, true},
		{"after a full reconnect", []sight{{K: "closed"}, {K: "e2ee"}, push}, true},
		{"from the backup", []sight{{K: "e2ee_down"}, {K: "e2ee"}, {K: "backup", M: "a", Code: 7}}, false},
		{"another text", []sight{{K: "e2ee_down"}, {K: "e2ee"}, {K: "push", M: "b", Code: 8}}, false},
	} {
		s := newSights()
		s.process()
		for _, y := range []sight{{K: "e2ee"}, push, {K: "e2ee_down"}, {K: "e2ee"}, push} {
			s.add(y) // before the refusal: it has been pushed, and the connection renewed
		}
		at := s.now()
		for _, y := range x.after {
			s.add(y)
		}
		if got := s.again(7, at); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}
	s := newSights()
	s.process()
	s.add(sight{K: "e2ee"})
	at := s.now()
	s.process() // after a SIGKILL
	s.add(sight{K: "e2ee"})
	if s.add(push); !s.again(7, at) {
		t.Error("after a SIGKILL")
	}
}

// f: sent_again only when nothing of that chat that the connector had came with it on that connection.
func TestWhichWayAnUnencryptedTextCameBack(t *testing.T) {
	n := sight{K: "push", M: "n", T: "chat", Code: 9, Plain: true}
	for _, x := range []struct {
		name  string
		after []sight
		want  string
	}{
		{"alone", []sight{n}, sentAgain},
		{"with a newer one", []sight{n, {K: "push", M: "new", T: "chat"}}, sentAgain},
		{"with an old one of another chat", []sight{{K: "load", M: "other", T: "else"}, n}, sentAgain},
		{"with an old one, as history", []sight{{K: "page", M: "old", T: "chat"}, n}, recoveredByLoad},
		{"with an old one, pushed", []sight{n, {K: "push", M: "old", T: "chat"}}, recoveredByLoad},
		{"with an old one in the inbox page that was not handed over", []sight{{K: "load", M: "old", T: "chat"}, n}, recoveredByLoad},
		{"as history", []sight{{K: "page", M: "n", T: "chat", Code: 9}}, sentAgain},
		{"alone, and in the inbox page", []sight{{K: "load", M: "n", T: "chat"}, n}, recoveredByLoad}, // R10
		{"alone, and in the inbox page that is told after it", []sight{n, {K: "load", M: "n", T: "chat"}}, recoveredByLoad},
		{"alone, and handed over", []sight{{K: "pushed", M: "n", T: "chat"}, n}, sentAgain},
		{"not at all", []sight{{K: "load", M: "old", T: "chat"}}, ""},
		{"from the backup", []sight{{K: "backup", M: "n", T: "chat", Code: 9}}, ""},
	} {
		s := newSights()
		s.process()
		s.add(sight{K: "push", M: "old", T: "chat", Code: 1})
		s.add(sight{K: "push", M: "other", T: "else"})
		s.add(sight{K: "pushed", M: "n", T: "chat"}) // refused
		at := s.now()
		s.add(sight{K: "closed"})
		s.add(sight{K: "inbox", M: "me"})
		for _, y := range x.after {
			s.add(y)
		}
		if got := s.wayBack(9, at); got != x.want {
			t.Errorf("%s: %q", x.name, got)
		}
	}
	s := newSights()
	s.process()
	s.add(sight{K: "inbox", M: "me"})
	at := s.now()
	if s.add(n); s.wayBack(9, at) != "" {
		t.Error("on the open connection nothing can be seen")
	}
	s.add(sight{K: "closed"})
	if s.add(n); s.wayBack(9, at) != "" {
		t.Error("a connection whose inbox page did not come is none")
	}
}

// k: an unsend that comes with a later connection counts: it is judged at the end.
func TestALateUnsendCounts(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = steps("changes", "restores", "closing"), 1, 1, 20*time.Second
	o.fault("nounsend")
	var targets []string
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "unsend that message") {
			targets = append(targets, o.ids[o.last])
		}
		if strings.Contains(text, "Press Enter to begin") {
			for _, id := range targets {
				put(o.markers, "queue", metaEvent{Op: "unsend", Thread: cPeer, Target: id})
			}
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || len(targets) != 4 {
		t.Fatal(err, targets)
	}
	for _, id := range []string{"unsend_encrypted", "unsend_unencrypted", "unsend_sent_encrypted", "unsend_sent_unencrypted"} {
		if find(t, r, id).Verdict != Pass {
			t.Errorf("%s: %+v %s", id, find(t, r, id), r.JSON())
		}
	}
}

// g: two heartbeats, and the last one after the last message.
func TestTheLastHeartbeatComesAfterTheLastMessage(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	p := stub(t, opts, func(string, string) string { return "{}" })
	beat := func() {
		r := httptest.NewRequest(http.MethodPost, p.crm.prefix, strings.NewReader(`{"type":"heartbeat"}`))
		r.Header.Set("Authorization", "Bearer t")
		p.crm.ServeHTTP(httptest.NewRecorder(), r)
		time.Sleep(time.Millisecond)
	}
	message := func() {
		p.crm.item(normalize.Item{RemoteID: newID(), PeerID: "5", Direction: "inbound", SentAt: time.Now().UnixMilli()}, false)
		time.Sleep(time.Millisecond)
	}
	for _, x := range []struct {
		do   []func()
		want bool
	}{{[]func(){beat, beat}, false}, {[]func(){message}, false}, {[]func(){message, beat, beat}, true}, {[]func(){message}, false}, {[]func(){beat}, true}} {
		for _, f := range x.do {
			f()
		}
		if p.counts(); p.r.EndCounted != x.want {
			t.Fatalf("%d heartbeats: %v", p.r.Heartbeats, p.r.EndCounted)
		}
	}
	q := newRun(opts, newReport())
	q.crm = newCRM("s", "t", q.texts)
	q.crm.itemAt, q.crm.beatAt, q.crm.beats = time.Now().Add(-time.Second), time.Now(), 1
	if q.counts(); q.r.EndCounted {
		t.Fatal("one heartbeat is not two")
	}
}

// i: a voice message or a photo that was sent before it was asked for, or a photo from the wrong side, is none.
func TestWhatWasSentBeforeItWasAskedForDoesNotCount(t *testing.T) {
	c := newCRM("s", "t", newTexts("k7q"))
	c.bind(cPeer)
	voice := func(id, way string, at time.Time) {
		c.voices[digest(id)] = Voice{Outcome: Seen}
		c.item(normalize.Item{RemoteID: id, PeerID: cPeer, Direction: way, Kind: normalize.KindAudio, SentAt: at.UnixMilli()}, false)
	}
	photo := func(id, way string, at time.Time) {
		c.item(normalize.Item{RemoteID: id, PeerID: cPeer, Direction: way, Body: normalize.LineViewOncePhoto, SentAt: at.UnixMilli()}, false)
	}
	voice("1:a", "inbound", time.Now())
	photo("1:b", "inbound", time.Now())
	c.wantContent()
	voice("1:c", "inbound", time.Now().Add(-time.Hour))
	voice("1:d", "outbound", time.Now().Add(-time.Hour))
	photo("1:e", "inbound", time.Now().Add(-time.Hour))
	photo("1:f", "outbound", time.Now())
	if c.in.Outcome == Seen || c.out.Outcome == Seen || c.once != 0 {
		t.Fatal(c.in, c.out, c.once)
	}
	voice("1:g", "inbound", time.Now())
	voice("1:h", "outbound", time.Now())
	photo("1:i", "inbound", time.Now())
	if c.in.Outcome != Seen || c.out.Outcome != Seen || c.once != 1 {
		t.Fatal(c.in, c.out, c.once)
	}
}

// "Each run has a random word of its own in every test text": the one that is sent from here too.
func TestTheTextSentFromHereHasTheWord(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		body = in["body"]
		_, _ = w.Write([]byte(`{"state":"accepted"}`))
	}))
	defer srv.Close()
	p := stub(t, opts, func(string, string) string { return "{}" })
	u, _ := url.Parse(srv.URL)
	p.port, _ = strconv.Atoi(u.Port())
	p.peers[0] = cPeer
	p.crm.marks[1] = &mark{peerID: cPeer}
	if _, _, err := p.sendHere(context.Background(), 1); err != nil || body != p.word+" "+TestText || p.texts.code(body) != 0 {
		t.Fatal(err, body)
	}
}

// m: the three moments, each with its control, in a whole run.
func TestTheThreeMomentsAndTheirControls(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.WaitFor = steps("look", "send", "closing"), 10*time.Second
	var asked []string
	o.on = func(text string) (string, bool) {
		for _, q := range []string{"were Messenger and Facebook closed", "did a Seen mark (", "Did the typing dots", "Was the tested account shown as active", "It shows that the connector was connected", "leave them there for half a minute", "show the tested account as active?", "did the Seen mark appear under", "show that it was typing?"} {
			if strings.Contains(text, q) {
				asked = append(asked, q)
			}
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || len(r.Owner.Watched) != 3 {
		t.Fatalf("%v %s", err, r.JSON())
	}
	for i, when := range []string{"at_rest", "after_the_sends", "after_the_restarts"} {
		if w := r.Owner.Watched[i]; w != (Watch{when, Yes, No, No, No, true, Yes, Yes, Yes}) {
			t.Errorf("%+v", w)
		}
	}
	// The text comes after what was seen, and the phone is opened after the text.
	if len(asked) != 9+9+10 || !slices.Equal(asked[:9], asked[9:18]) || asked[4] != "It shows that the connector was connected" || asked[5] != "leave them there for half a minute" {
		t.Errorf("%q", asked)
	}
	for _, id := range []string{"no_seen_mark", "no_typing", "not_active"} {
		if find(t, r, id).Verdict != Pass {
			t.Error(id, find(t, r, id).Why)
		}
	}
}
