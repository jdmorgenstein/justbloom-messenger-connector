package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

// The findings of the two reviews of 6d077e3f: S1 to S11 (security) and M1 to M19 (code review).

func (o *owner) shown() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.screen.String()
}

// sayHook does something when a line is shown.
type sayHook struct {
	*owner
	f func(text string)
}

func (s *sayHook) Say(text string) { s.owner.Say(text); s.f(text) }

func steps(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// S1, M1, M19: after a check nothing is asked of Facebook again. No password, no sign-in, no connection.
func TestNothingIsTriedAfterFacebookStops(t *testing.T) {
	t.Parallel()
	o, opts, temp := start(t)
	passwords, logins, connects := 0, 0, 0
	stopped := make(chan struct{}) // the question that was open may outlive the run
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Password (not shown") {
			passwords++
		}
		if strings.Contains(text, "One more sign-in") {
			t.Error("a sign-in was offered")
		}
		if strings.Contains(text, "Message request 1") {
			logins, connects = len(list(o.markers, "logins")), len(list(o.markers, "connects"))
			close(stopped)
			put(o.markers, "queue", metaEvent{Op: "stop"})
			time.Sleep(300 * time.Millisecond)
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	<-stopped
	if err != nil || r.Ended != "stopped_by_facebook" || r.NeedsPerson["check_needed"] != 1 || r.SecondSignIn != NotRun || passwords != 1 || len(list(o.markers, "logins")) != logins || len(list(o.markers, "connects")) != connects || !r.FolderDeleted {
		t.Fatalf("%v passwords %d connects %d %s", err, passwords, len(list(o.markers, "connects")), r.JSON())
	}
	if find(t, r, "not_stopped").Verdict != Fail || r.Result != "fail" || !strings.Contains(r.Summary(), "FACEBOOK STOPPED THE SESSION") || !strings.Contains(string(r.Text()), "(check_needed)") {
		t.Fatal("a stopped run reads as a harmless one:\n" + r.Summary())
	}
	if !strings.Contains(o.shown(), farewellText) {
		t.Fatal("it must say what is still at Facebook")
	}
	if left, _ := os.ReadDir(temp); len(left) != 0 {
		t.Fatal("the folder is still there")
	}
}

// S1: the second sign-in needs a word. Enter is none.
func TestASecondSignInNeedsAWord(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("after")
	o.on = func(text string) (string, bool) { return "", strings.Contains(text, "One more sign-in") }
	r, err := Run(context.Background(), opts)
	if err != nil || r.SecondSignIn != Skipped || len(list(o.markers, "connects")) != 1 {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// S2, M5: the import asks nothing more after a check, and the proof notices while it reads.
func TestTheImportStopsWithFacebook(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("fetchfails")
	opts.only, opts.ImportStall, opts.ImportMax, opts.WaitFor = steps("import"), time.Minute, time.Minute, time.Minute
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "6-digit PIN") && o.pins == 1 {
			o.later(time.Second, func() { put(o.markers, "queue", metaEvent{Op: "stop"}) })
		}
		return "", false
	}
	began := time.Now()
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "stopped_by_facebook" || time.Since(began) > 15*time.Second {
		t.Fatalf("%v after %v %s", err, time.Since(began), r.JSON())
	}
	if n := len(list(o.markers, "fetches")); n > badPages {
		t.Fatalf("%d requests", n)
	}
}

// S2: behind a shut gate nothing is asked of Facebook, whichever way. A wait, a question and a start of a connector end too.
func TestBehindTheGateNothingIsCalled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := fake.New(nil)
	w := observe(f, newObserver(&strings.Builder{}, random(32), newTexts("k7q")), 0, nil)
	h := w.History()
	for range 5 {
		f.Secure().SetBackupError(nil)
		_, _ = h.FetchPage(ctx, provider.PageRequest{ThreadID: "1"})
	}
	if f.CallCount(fake.CallFetchPage) != 5 {
		t.Fatal("pages that come are no reason to stop")
	}
	failing := observedHistory{failingHistory{h.(observedHistory).History}, w}
	for range 9 {
		_, _ = failing.FetchPage(ctx, provider.PageRequest{ThreadID: "1"})
	}
	if n := f.CallCount(fake.CallFetchPage) - 5; n != badPages {
		t.Fatalf("%d requests that failed", n)
	}
	w.badPages = 0
	w.stop("check_needed")
	before := 0
	count := func() (n int) {
		for _, c := range f.Calls() {
			if c.Method != "Close" {
				n++
			}
		}
		return
	}
	before = count()
	_ = w.Connect(ctx)
	_, _ = w.Login(ctx, provider.LoginInput{Kind: provider.InputPassword})
	_, _ = w.Send(ctx, "1", "x")
	_, _, _ = w.Download(ctx, provider.MediaRef{ID: "1"})
	if _, err := (&observed{Provider: refusing{f, nil}, o: w.o, why: "check_needed"}).readOn(ctx, provider.FolderInbox); err == nil {
		t.Fatal("a page was asked for behind a shut gate")
	}
	_ = h.HasBackup(ctx)
	_, _ = h.SubmitPIN(ctx, "111111")
	_, _ = h.Threads(ctx)
	_, _ = h.FetchPage(ctx, provider.PageRequest{ThreadID: "1"})
	if count() != before {
		t.Fatal("Facebook was called behind a shut gate")
	}
	_, opts, _ := start(t)
	opts.defaults()
	opts.Command = func() *exec.Cmd { t.Error("a connector was started"); return exec.Command("/usr/bin/true") }
	p := newRun(opts, newReport())
	p.sights.add(sight{K: "stop", Row: "check_needed"})
	began := time.Now()
	if p.until(ctx, time.Minute, func() bool { return false }) || time.Since(began) > time.Second {
		t.Fatal("it waited on")
	}
	if err := p.spawn(ctx); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if _, err := p.ask(ctx, "?"); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if _, err := p.secret(ctx, "?"); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
	if err := p.drop(ctx, 0); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
}

type failingHistory struct{ provider.History }

func (f failingHistory) FetchPage(ctx context.Context, req provider.PageRequest) (provider.HistoryPage, error) {
	_, _ = f.History.FetchPage(ctx, req)
	return provider.HistoryPage{}, errors.New("not now")
}

// M5: one that stands still ends by itself, is not observed, and the run goes on. Three failed requests are the last.
func TestAHangingImportEnds(t *testing.T) {
	t.Parallel()
	for _, x := range []struct{ stall, most time.Duration }{{2 * time.Second, time.Minute}, {time.Minute, 2 * time.Second}} {
		o, opts, _ := start(t)
		o.fault("fetchfails")
		opts.only, opts.ImportStall, opts.ImportMax, opts.WaitFor = steps("import", "send"), x.stall, x.most, time.Minute
		began := time.Now()
		r, err := Run(context.Background(), opts)
		if err != nil || r.Ended != "finished" || time.Since(began) > 20*time.Second || len(r.Sends) != 2 || find(t, r, "history").Verdict != NotObserved || find(t, r, "load_importing").Verdict != NotObserved || len(list(o.markers, "fetches")) > badPages {
			t.Fatalf("%v after %v requests %d %s", err, time.Since(began), len(list(o.markers, "fetches")), r.JSON())
		}
	}
}

// S3, M2: a limit, a suspension or any refusal is asked once and ends the run. An unreachable Facebook may be tried three times.
// R5: what is no answer of Facebook's is no stop by Facebook, and fails nothing.
func TestALimitOrARefusalEndsItAtOnce(t *testing.T) {
	t.Parallel()
	for fault, x := range map[string]struct{ why, ended string }{"ratelimited": {"rate_limited", "stopped_by_facebook"}, "suspended": {"blocked", "stopped_by_facebook"}, "inbox": {connectFailed, "could_not_connect"}} {
		o, opts, _ := start(t)
		o.fault(fault)
		opts.only, opts.WaitFor = steps("restores"), 20*time.Second
		r, err := Run(context.Background(), opts)
		if n := len(list(o.markers, "connects")); err != nil || n != 2 || r.Ended != x.ended || r.NeedsPerson[x.why] != 1 || r.Kills != 0 || r.Result == "pass" {
			t.Fatalf("%s: %v connects %d %s", fault, err, n, r.JSON())
		}
		if said := strings.Contains(o.shown(), "Facebook stopped the session"); said != (x.ended == "stopped_by_facebook") {
			t.Fatalf("%s: %s", fault, o.shown())
		}
		if v := find(t, r, "not_stopped").Verdict; (v == Fail) != (x.ended == "stopped_by_facebook") {
			t.Fatalf("%s: %s", fault, v)
		}
	}
	o, opts, _ := start(t)
	o.fault("connect")
	opts.only, opts.WaitFor = steps("restores"), 400*time.Millisecond
	r, err := Run(context.Background(), opts)
	if n := len(list(o.markers, "connects")); err != nil || n != 4 || r.Ended != "could_not_connect" || r.NeedsPerson[connectFailed] != 1 || r.Kills != 0 {
		t.Fatalf("unreachable: %v connects %d %s", err, n, r.JSON())
	}
	if c := find(t, r, "not_stopped"); c.Verdict != NotObserved || c.Why != whyNoConnect || r.Result == "fail" || strings.Contains(r.Summary(), "FACEBOOK STOPPED") || strings.Contains(o.shown(), "Facebook stopped the session") {
		t.Fatal("a network that is away reads as Facebook's:\n" + r.Summary())
	}
}

// M3: a check while the vault refuses everything is seen, and no process is started after it.
func TestAStopWhileTheVaultRefuses(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "takes nothing") {
			put(o.markers, "queue", metaEvent{Op: "stop"})
			time.Sleep(300 * time.Millisecond)
		}
		return "", false
	}
	opts.only = steps("refusals")
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "stopped_by_facebook" || r.NeedsPerson["check_needed"] != 1 || len(list(o.markers, "connects")) != 1 || find(t, r, "again_encrypted").Verdict == Pass {
		t.Fatalf("%v connects %d %s", err, len(list(o.markers, "connects")), r.JSON())
	}
}

// Low finding: the libraries' own new connections have an end too, and a ban of the encrypted connection is one.
func TestWhatTheLibrariesTryAgainHasAnEnd(t *testing.T) {
	t.Parallel()
	for op, x := range map[string]struct {
		n   int
		why string
	}{"reconnect": {mostReconnects + 1, connectFailed}, "down": {mostDowns + 1, connectFailed}, "ban": {1, "blocked"}, "limit": {1, "rate_limited"}} {
		o, opts, _ := start(t)
		opts.only, opts.IdleFor = steps("look"), 20*time.Second
		done := make(chan struct{})
		o.on = func(text string) (string, bool) {
			if strings.Contains(text, "Turn on Active Status") {
				for range x.n {
					put(o.markers, "queue", metaEvent{Op: op})
				}
				close(done) // the run may be over by now
			}
			return "", false
		}
		began := time.Now()
		r, err := Run(context.Background(), opts)
		<-done
		if err != nil || r.Ended != map[bool]string{true: "could_not_connect", false: "stopped_by_facebook"}[x.why == connectFailed] || r.NeedsPerson[x.why] != 1 || time.Since(began) > 15*time.Second {
			t.Fatalf("%s: %v %s", op, err, r.JSON())
		}
	}
}

// S4: Facebook took the password and then asked for a check. Nothing says that nothing is left.
func TestACheckRightAfterTheSignIn(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("firstconnect")
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "stopped_by_facebook" || r.NeedsPerson["check_needed"] != 1 || !strings.HasPrefix(strings.TrimSpace(r.Summary()), "FACEBOOK STOPPED") || r.Connected || r.SignInErrors["check_needed"] != 1 || !r.SignInTried || find(t, r, "not_stopped").Verdict != Fail {
		t.Fatalf("%v %s", err, r.JSON())
	}
	if s := o.shown(); strings.Contains(s, "Nothing is left") || !strings.Contains(s, farewellText) {
		t.Fatal(s)
	}
}

// S4, S7: at every way out, what is still at Facebook is said last, and whether a password was given is told apart.
func TestCtrlCSaysWhatIsStillAtFacebook(t *testing.T) {
	t.Parallel()
	for at, given := range map[string]bool{"Email or username": false, "Password (not shown": false, "security code (not shown": true, "type TEST": true, "type ACCEPT": true} {
		o, opts, _ := start(t)
		ctx, cancel := context.WithCancel(context.Background())
		never := make(chan struct{})
		o.on = func(text string) (string, bool) {
			if strings.Contains(text, at) {
				cancel()
				<-never
				return "", true
			}
			return "", false
		}
		r, _ := Run(ctx, opts)
		s := o.shown()
		close(never)
		if r.SignInTried != given || strings.Contains(s, farewellText) != given || strings.Contains(s, "No password was given to Facebook.") == given || !strings.HasSuffix(strings.TrimSpace(s), lastLine) {
			t.Fatalf("%s: %s", at, s)
		}
	}
}

// S5: the account's name is confirmed before the PIN is asked for, and in the second sign-in it must be the same account.
func TestAnotherAccountEndsIt(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("wrongaccount")
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "wrong_account" || r.AccountSaid || o.pins != 0 || len(list(o.markers, "fetches")) != 0 || !r.FolderDeleted || r.Result == "pass" {
		t.Fatalf("%v %s", err, r.JSON())
	}
	if !strings.Contains(o.shown(), "Facebook signed in this account: "+cName+" (its number ends with 0077). ") {
		t.Fatal("the name was not shown")
	}
	clean(t, "the report", string(r.JSON())+string(r.Text()))

	o, opts, _ = start(t)
	o.fault("secondother")
	opts.only = steps("after")
	r, err = Run(context.Background(), opts)
	if err != nil || r.SecondSignIn != NotSeen || r.Approved || !strings.Contains(o.shown(), "That is another account than before.") {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// S7: what was not done is said, with the folder's path. What was not done is never reported as done.
func TestWhatFailedIsSaid(t *testing.T) {
	t.Parallel()
	o, opts, temp := start(t)
	opts.only = steps("look")
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "typing dots") {
			_ = os.Chmod(temp, 0o500)
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	_ = os.Chmod(temp, 0o700)
	left, _ := os.ReadDir(temp)
	if err != nil || r.FolderDeleted || len(left) != 1 || find(t, r, "end").Verdict != Fail {
		t.Fatalf("%v %s", err, r.JSON())
	}
	if s := o.shown(); !strings.Contains(s, "could NOT be deleted") || !strings.Contains(s, "rm -rf '"+filepath.Join(temp, left[0].Name())+"'") || strings.Contains(s, "was deleted") {
		t.Fatal(s)
	}
}

// S7 (should fix): an answer to a DELETE of no session is no sign-out.
func TestOnlyASessionsAnswerIsASignOut(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{`{"remoteStopped":false}`: false, `{"remoteStopped":false,"undelivered":2}`: true} {
		o, opts, _ := start(t)
		opts.defaults()
		p := stub(t, opts, func(string, string) string { return body })
		p.cleanUp()
		if p.r.SignOutAsked != want || want && p.r.Undelivered != 2 {
			t.Fatalf("%s: %+v", body, p.r.SignOutAsked)
		}
		_ = o
	}
}

// M4: with the connector off, cleaning up does not start it: that would connect to Facebook.
func TestCleaningUpConnectsToNothing(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.Restores, opts.SyncStops, opts.DownFor = steps("restores"), 1, 1, 20*time.Second
	ctx, cancel := context.WithCancel(context.Background())
	before := 0
	opts.Console = &sayHook{o, func(text string) {
		if strings.HasPrefix(text, "Off for ") {
			before = len(list(o.markers, "connects"))
			cancel()
		}
	}}
	r, _ := Run(ctx, opts)
	if n := len(list(o.markers, "connects")); before == 0 || n != before || r.SignOutAsked || !r.NotRunning || !r.FolderDeleted || find(t, r, "end").Verdict != NotObserved {
		t.Fatalf("%d, then %d: %s", before, n, r.JSON())
	}
	if !strings.Contains(o.shown(), "was not running any more") {
		t.Fatal("it must say that it was not asked")
	}
}

// stub is a run whose connector is this function.
func stub(t *testing.T, opts Options, answer func(method, path string) string) *run {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(answer(r.Method, r.URL.Path)))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	p := newRun(opts, newReport())
	p.port, _ = strconv.Atoi(u.Port())
	p.dir = filepath.Join(t.TempDir(), folderName+"1")
	p.crm = newCRM(p.session, "t", p.texts)
	cmd := exec.Command("/bin/cat")
	_, _ = cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kid := &child{cmd: cmd, exited: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(kid.exited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	p.child = kid
	return p
}

// M6: a step that is over is not asked for again and again. Where the sign-in stands is asked, and it ends.
func TestASignInStepThatIsOver(t *testing.T) {
	t.Parallel()
	var posts atomic.Int64
	run := func(first, after, refusal string) (*owner, *run, error) {
		o, opts, _ := start(t)
		opts.defaults()
		posts.Store(0)
		p := stub(t, opts, func(method, _ string) string {
			switch method {
			case http.MethodPut:
				return first
			case http.MethodPost:
				posts.Add(1)
				return refusal
			}
			return after
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return o, p, p.signIn(ctx, "t")
	}
	pin := `{"state":"connected_pin","account":{"id":"1","name":"x"}}`
	o, p, err := run(pin, `{"state":"ready","account":{"id":"1","name":"x"}}`, `{"error":"wrong_step"}`)
	if err != nil || posts.Load() != 1 || p.r.PINAccepted || !strings.Contains(o.shown(), "That was not taken: wrong_step") {
		t.Fatal("the PIN step was over:", err, posts.Load(), p.r.PINAccepted)
	}
	o, _, err = run(`{"state":"waiting_code","codeKind":"app"}`, `{"state":"closed","error":"expired"}`, `{"error":"wrong_step"}`)
	if !errors.Is(err, errEnded) || posts.Load() != 1 || !strings.Contains(o.shown(), "expired") {
		t.Fatal("the code step was over:", err, posts.Load())
	}
	_, _, err = run(`{"state":"waiting_code","codeKind":"app"}`, `{"state":"waiting_code","codeKind":"app"}`, `{"error":"invalid"}`)
	if !errors.Is(err, errEnded) || posts.Load() != 3 {
		t.Fatal("refused again and again:", err, posts.Load())
	}
}

// M7: a connector that ends by itself ends the run as that, and is never counted as a kill of the proof's.
func TestAConnectorThatDiesIsSeen(t *testing.T) {
	t.Parallel()
	setup := func() (*owner, Options, *atomic.Pointer[exec.Cmd]) {
		o, opts, _ := start(t)
		command, kid := opts.Command, &atomic.Pointer[exec.Cmd]{}
		opts.Command = func() *exec.Cmd { c := command(); kid.Store(c); return c }
		return o, opts, kid
	}
	o, opts, kid := setup()
	opts.only = steps("look", "voices", "settle")
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "voice message (hold") {
			_ = kid.Load().Process.Kill()
			time.Sleep(100 * time.Millisecond)
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "connector_died" || r.Deaths != 1 || find(t, r, "connector_alive").Verdict != Fail || find(t, r, "voice_received").Verdict == Fail || !strings.Contains(r.Summary(), "THE CONNECTOR ENDED BY ITSELF") {
		t.Fatalf("%v %s", err, r.JSON())
	}
	o, opts, kid2 := setup()
	opts.only = steps("restores")
	opts.Console = &sayHook{o, func(text string) {
		if strings.HasPrefix(text, "Restart 2 ") {
			_ = kid2.Load().Process.Kill()
			time.Sleep(50 * time.Millisecond)
		}
	}}
	r, err = Run(context.Background(), opts)
	if err != nil || r.Ended != "connector_died" || r.Kills != 2 || r.Terms != 0 || find(t, r, "restores_kill").Verdict == Pass {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// M8: a Mac that slept is noticed, and then the run has not passed.
func TestAMacThatSleptIsNoticed(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("send")
	var add atomic.Int64
	opts.wall = func() time.Time { return time.Now().Add(time.Duration(add.Load())) }
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "did a Seen mark (") {
			add.Store(int64(2 * time.Minute))
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || r.SleptSeconds < 115 || r.SleptSeconds > 125 || find(t, r, "awake").Verdict != NotObserved || r.Result == "pass" {
		t.Fatalf("%v %d", err, r.SleptSeconds)
	}
}

// M9: Enter is no answer to "It did not come" and to a yes-or-no question.
func TestEnterIsNoAnswer(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("noedit")
	opts.only, opts.WaitFor = steps("changes"), 300*time.Millisecond
	asked := map[string]int{}
	o.on = func(text string) (string, bool) {
		for _, q := range []string{"It did not come", "NOT end-to-end encrypted"} {
			if strings.Contains(text, q) {
				asked[q]++
				return "", asked[q] < 3
			}
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || asked["It did not come"] < 4 || asked["NOT end-to-end encrypted"] != 3 || r.HasPlain != Yes {
		t.Fatal(err, asked, r.HasPlain)
	}
}

// S10, M10: a second run on the same account. The chats and the backup still hold the first run's texts and numbers, and even
// ones with the same word do not count, in any part.
func TestASecondRunOnTheSameAccount(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.word, opts.WaitFor = "k7q", 20*time.Second
	old := time.Now().Add(-24 * time.Hour)
	for n := 1; n <= 60; n++ {
		for _, text := range []string{fmt.Sprintf("k7q %d", n), fmt.Sprintf("k7q %d", 1000+n), fmt.Sprintf("jbtest%d", n)} {
			put(o.markers, "backup", metaEvent{Op: "text", ID: "55" + text, Thread: cPeer, Text: text, Self: n%3 == 0, At: old})
		}
	}
	r, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if c.Verdict == Fail {
			t.Errorf("%s: %s", c.ID, c.Why)
		}
	}
	if r.judge(); r.Result != "pass" || r.Requests[0].Straight || r.SameIDs.ReceivedDiffers+r.SameIDs.SentDiffers != 0 || r.Requests[0].Before {
		t.Fatalf("%s", r.JSON())
	}
	// On the build of step 1, which read requests, the same run is incomplete and names step 2.
	r.ReadsRequests = true
	if r.judge(); r.Result != "incomplete" || !strings.Contains(r.Summary(), firstRun) {
		t.Fatalf("first run: %s", r.JSON())
	}
}

// M10: what was never sent does not arrive because an earlier run's text did, and nothing is sent to whoever wrote it.
func TestAnEarlierRunsTextsProveNothing(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.word = "k7q"
	for n := 1; n <= 80; n++ {
		put(o.markers, "backup", metaEvent{Op: "text", ID: strconv.Itoa(5000 + n), Thread: cPeer, Text: fmt.Sprintf("k7q %d", n), Self: n == 2, At: time.Now().Add(-49 * time.Hour)})
	}
	o.fault("nothing")
	opts.only, opts.WaitFor = steps("import", "send", "changes"), 700*time.Millisecond
	r, err := Run(context.Background(), opts)
	if err != nil || len(r.Sends) != 0 || strings.Contains(o.shown(), "It came.") || find(t, r, "delete_for_you_encrypted").Verdict == Pass {
		t.Fatalf("%v %s", err, r.JSON())
	}
	// Old numbers with this run's word, as history, for new ones that are lost.
	o, opts, _ = start(t)
	opts.word, opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = "k7q", steps("restores"), 1, 1, 3*time.Second
	o.fault("noplain")
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Press Enter to begin") {
			for n := 1; n <= 5; n++ {
				put(o.markers, "queue", metaEvent{Op: "page", ID: strconv.Itoa(44000 + n), Thread: cPeer, Text: fmt.Sprintf("k7q %d", 1000+n), At: time.Now().Add(-24 * time.Hour)})
			}
			return "", true
		}
		return "1005", strings.Contains(text, "number of the last text") || strings.Contains(text, "higher than any that came")
	}
	r, err = Run(context.Background(), opts)
	if err != nil || r.RestoreGotEncrypted != 0 || find(t, r, "restarts_arrived_encrypted").Verdict != Fail {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// S10: a chat with somebody else is not the one under test. It is asked for again, and nothing is sent there.
func TestSomebodyElseIsNotUnderTest(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("look", "send")
	stranger := false
	o.on = func(text string) (string, bool) {
		if code := askedText.FindString(text); !stranger && strings.Contains(text, "send this text") && len(list(o.markers, "sent")) >= 3 {
			stranger = true
			put(o.markers, "queue", metaEvent{Op: "text", ID: "9999", Thread: cStranger, Text: code, Folder: provider.FolderInbox})
			return "", true
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || !stranger || !strings.Contains(o.shown(), "with somebody else than before") || len(r.Sends) != 2 {
		t.Fatalf("%v %s", err, o.shown())
	}
	p := newRun(opts, newReport())
	p.crm = newCRM("s", "t", p.texts)
	p.crm.marks[1] = &mark{peerID: cStranger}
	if state, _, err := p.sendHere(context.Background(), 1); state != "" || err != nil {
		t.Fatal("a text went to somebody who is not under test")
	}
}

// Should fix: a voice message or a view-once photo of somebody else is not the one asked for.
func TestOnlyThePeopleUnderTestCount(t *testing.T) {
	t.Parallel()
	for peer, want := range map[string]bool{cPeer: true, cStranger: false} {
		c := newCRM("s", "t", newTexts("k7q"))
		c.bind(cPeer)
		c.voices[digest("1:v")] = Voice{Outcome: Seen}
		c.wantContent()
		now := time.Now().UnixMilli()
		c.item(normalize.Item{RemoteID: "1:v", PeerID: peer, Direction: "inbound", Kind: normalize.KindAudio, SentAt: now}, false)
		c.item(normalize.Item{RemoteID: "1:o", PeerID: peer, Direction: "inbound", Body: normalize.LineViewOncePhoto, SentAt: now}, false)
		if (c.in.Outcome == Seen) != want || (c.once == 1) != want {
			t.Fatal(peer, c.in, c.once)
		}
	}
}

// M14: what is pushed at a connect is not the backup's, whatever it says.
func TestAnEmptyBackupIsNoImport(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	_ = os.RemoveAll(filepath.Join(o.markers, "backup"))
	put(o.markers, "queue", metaEvent{Op: "page", ID: "44001", Thread: cPeer, Text: "x", At: time.Now().Add(-24 * time.Hour)})
	opts.only = steps("import", "settle")
	r, err := Run(context.Background(), opts)
	if err != nil || r.HistoryItems == 0 || find(t, r, "history").Verdict != NotObserved {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// M16: a delete that comes later, with another connection, counts.
func TestADeleteForYouThatComesLater(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.Restores, opts.SyncStops = steps("changes", "restores", "closing"), 1, 1
	target := ""
	o.on = func(text string) (string, bool) {
		if target == "" && strings.Contains(text, "FOR YOU only") {
			target = o.ids[askedText.FindString(text)]
		}
		if strings.Contains(text, "Press Enter to begin") {
			put(o.markers, "queue", metaEvent{Op: "unsend", Thread: cPeer, Target: target})
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || r.DeleteForYou[0].Received != Seen || find(t, r, "delete_for_you_encrypted").Verdict != Fail || find(t, r, "delete_for_you_unencrypted").Verdict != Pass {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// M18: a number sent just before Enter is one of them, and one message over all the restarts shows nothing.
func TestTheNumbersOfTheRestarts(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("noplain")
	opts.only, opts.Restores, opts.SyncStops, opts.WaitFor = steps("restores"), 1, 1, 1500*time.Millisecond
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Press Enter to begin") {
			o.text(o.word+" 1001", false, false, 0)
			time.Sleep(300 * time.Millisecond)
			return "", true
		}
		return "1001", strings.Contains(text, "number of the last text") || strings.Contains(text, "higher than any that came")
	}
	r, err := Run(context.Background(), opts)
	if err != nil || r.RestoreSentEncrypted != 1 || r.RestoreGotEncrypted != 1 || r.EmptyWindows[0] == 0 {
		t.Fatalf("%v %s", err, r.JSON())
	}
	if c := find(t, r, "restarts_arrived_encrypted"); c.Verdict != NotObserved || c.Why != whyThin {
		t.Fatalf("%+v", c)
	}
	if c := find(t, r, "sync_answers"); c.Verdict != NotObserved {
		t.Fatalf("%+v", c)
	}
}

// M18: every one of the sync stops needs something sent while the connector was off, in each kind of chat.
func TestEverySyncStopNeedsAMessage(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("noplain")
	opts.only, opts.Restores, opts.SyncStops, opts.WaitFor, opts.DownFor = steps("restores"), 1, 2, 1500*time.Millisecond, 400*time.Millisecond
	n, off := 0, 0
	number := func() {
		n++
		o.text(fmt.Sprintf("%s %d", o.word, 1000+n), false, false, 0)
	}
	opts.Console = &sayHook{o, func(text string) {
		if strings.HasPrefix(text, "Off for ") {
			if off++; off == 1 {
				time.Sleep(20 * time.Millisecond)
				number()
			}
		}
	}}
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Press Enter to begin") {
			return "", true
		}
		return strconv.Itoa(1000 + n), strings.Contains(text, "number of the last text") || strings.Contains(text, "higher than any that came")
	}
	r, err := Run(context.Background(), opts)
	if err != nil || off != 2 || r.SyncWhileDown != 1 || r.SyncEmpty != 1 || find(t, r, "sync_answers").Verdict != NotObserved {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// Should fix: when the first text does not come, the owner can end it there.
func TestItCanEndWhenNothingComes(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("nothing")
	opts.only, opts.WaitFor = steps("look", "send"), 200*time.Millisecond
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "stopped_by_owner" || !r.FolderDeleted || strings.Contains(o.shown(), "to answer it from here") {
		t.Fatalf("%v %s", err, r.JSON())
	}
}

// Should fix: what came straight into the inbox was no request, and does not fail the request part.
func TestARequestThatIsNone(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("early")
	o.fault("straight")
	opts.only, opts.HoldFor, opts.WaitFor = steps("requests"), time.Second, time.Second
	r, err := Run(context.Background(), opts)
	r.ReadsRequests = false // as on a build that holds them
	if c := find(t, r, "request_before_encrypted"); err != nil || c.Verdict != NotObserved || c.Why != whyStraight {
		t.Fatalf("%v %+v %+v", err, c, r.Requests)
	}
}

// S6: a crash of the proof's own, in a step or at the keyboard, still cleans up, and leaves no process.
func TestACrashStillCleansUp(t *testing.T) {
	t.Parallel()
	for at, why := range map[string]string{"Measuring the connector": "crash", "Press Enter to answer it": "keyboard"} {
		o, opts, temp := start(t)
		var kid *exec.Cmd
		command := opts.Command
		opts.Command = func() *exec.Cmd { kid = command(); return kid }
		opts.only = steps("look", "send")
		crash := func(text string) {
			if strings.Contains(text, at) {
				panic(cText)
			}
		}
		opts.Console = &sayHook{o, crash}
		o.on = func(text string) (string, bool) { crash(text); return "", false }
		r, err := Run(context.Background(), opts)
		if err == nil || r.Ended != "failed" || r.Reason != why || !r.FolderDeleted || !r.SignOutAsked || kid.ProcessState == nil {
			t.Fatalf("%s: %v %s", at, err, r.JSON())
		}
		if left, _ := os.ReadDir(temp); len(left) != 0 {
			t.Fatal("the folder is still there")
		}
		if !strings.Contains(o.shown(), farewellText) {
			t.Fatal("it must say what is still at Facebook")
		}
	}
}

// Low findings: a child takes only the proof's own arrangement.
func TestAChildTakesNoOtherConfiguration(t *testing.T) {
	t.Parallel()
	good := t.TempDir()
	_ = os.Chmod(good, 0o700)
	open := filepath.Join(good, "open")
	_ = os.Mkdir(open, 0o755)
	link := filepath.Join(good, "link")
	_ = os.Symlink(good, link)
	ok := childConfig{Dir: good, CRM: "http://127.0.0.1:1234", Word: "k7q"}
	if !ok.fit() {
		t.Fatal("the proof's own arrangement was refused")
	}
	if err := Child(config(t, ok), &strings.Builder{}, noProvider); err != nil {
		t.Fatal(err)
	}
	for _, c := range []childConfig{{Dir: good, CRM: "http://example.test", Word: "k7q"}, {Dir: good, CRM: "http://127.0.0.1:1@example.test", Word: "k7q"}, {Dir: good, CRM: "https://127.0.0.1:1", Word: "k7q"},
		{Dir: open, CRM: ok.CRM, Word: "k7q"}, {Dir: link, CRM: ok.CRM, Word: "k7q"}, {Dir: filepath.Join(good, "none"), CRM: ok.CRM, Word: "k7q"}, {Dir: good, CRM: ok.CRM}} {
		if c.fit() {
			t.Fatalf("%+v", c)
		}
		if err := Child(config(t, c), &strings.Builder{}, noProvider); err == nil {
			t.Fatalf("%+v was taken", c)
		}
	}
}

// config is a child's standard input, with everything else it needs to run.
func config(t *testing.T, c childConfig) io.Reader {
	t.Helper()
	c.Key, c.Admin, c.Session = random(32), "a", newID()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReader(string(raw) + "\n")
}

func noProvider(context.Context, map[string][]byte, service.Vault, *logx.Logger) (provider.Provider, error) {
	return nil, errors.New("no")
}

// Low finding: nothing is sent to the port of a connector that is gone. It may be somebody else's by now.
func TestNothingGoesToAPortThatMayBeSomebodyElses(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	calls := 0
	p := stub(t, opts, func(string, string) string { calls++; return "{}" })
	if _, err := p.call(context.Background(), http.MethodGet, "", nil); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	_ = p.child.cmd.Process.Kill()
	<-p.child.exited
	if _, err := p.call(context.Background(), http.MethodPost, "/sign-in", map[string]string{"password": cPass}); err == nil || calls != 1 {
		t.Fatal("it was sent")
	}
}

// M11: what the vault says is no proof of a connection: it needs the inbox page's account and both connections.
func TestOnlyWhatTheLibrariesSayIsAConnection(t *testing.T) {
	t.Parallel()
	_, opts, _ := start(t)
	opts.defaults()
	opts.WaitFor = 100 * time.Millisecond
	p := stub(t, opts, func(string, string) string {
		return `{"state":"ready","lastProviderAt":1,"account":{"id":"1","name":"x"}}`
	})
	for _, kinds := range [][]string{{}, {"inbox"}, {"inbox", "socket"}, {"inbox", "e2ee"}, {"socket", "e2ee"}, {"inbox", "socket_again", "e2ee"}} {
		p.sights.process()
		for _, k := range kinds {
			p.sights.add(sight{K: k, M: "h"})
		}
		if p.back(context.Background()) {
			t.Fatal(kinds, "is no connection")
		}
	}
	for _, k := range []string{"inbox", "socket", "e2ee"} {
		p.sights.add(sight{K: k, M: "h"})
	}
	if !p.back(context.Background()) {
		t.Fatal("it is connected")
	}
	if p.sights.process(); p.sights.socket {
		t.Fatal("a new process is not connected yet")
	}
}

// S11 and the intro: what keeps the owner safe is on the screen before START.
func TestTheIntroSaysWhatKeepsTheOwnerSafe(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"YOUR OWN ACCOUNT", "lock or flag", "about 40 connections", "20 kill-and-restores", "only on this Mac", "chats under test", "Mac's own Terminal", "private window", "Claude", "tee", "git status", "git rev-parse HEAD", "stays at Facebook", lastLine, "change the tested account's", "$TMPDIR" + folderName, "stty sane", "close the lid", "Plugged in", "four hours", "at least 24 hours between two runs", "may stay valid", "passes nothing"} {
		if !strings.Contains(strings.ToLower(intro), strings.ToLower(s)) {
			t.Errorf("the intro does not say %q", s)
		}
	}
	for _, s := range []string{"JustBloom in Facebook", "Nothing is left signed in", "spare", "SPARE", "real people out"} {
		for _, text := range []string{intro, farewellText} {
			if strings.Contains(text, s) {
				t.Errorf("%q is not true", s)
			}
		}
	}
}

// [O1]: the proof runs on the owner's own account. It goes on only when he types both that this is the account he means
// to test and that he accepts that Meta may lock or flag it; one without the other ends it before the PIN.
func TestTheOwnerConfirmsHisAccountAndTheRisk(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	o.fault("norisk")
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "wrong_account" || r.AccountSaid || o.pins != 0 || len(list(o.markers, "fetches")) != 0 || !r.FolderDeleted || r.Result == "pass" {
		t.Fatalf("%v %s", err, r.JSON())
	}
	s := o.shown()
	for _, want := range []string{"Facebook signed in this account: " + cName, "the account you mean to test", "type TEST", "Meta may lock or flag", "type ACCEPT"} {
		if !strings.Contains(s, want) {
			t.Errorf("not shown: %q", want)
		}
	}
	if strings.Index(s, "type TEST") > strings.Index(s, "type ACCEPT") {
		t.Error("the risk was asked before the account")
	}
	if !strings.Contains(string(r.JSON()), `"ownerConfirmedTheAccountAndTheRisk": false`) || strings.Contains(string(r.JSON()), "Spare") {
		t.Fatal(string(r.JSON()))
	}
	if !strings.Contains(string(r.Text()), endings["wrong_account"]) || !strings.Contains(endings["wrong_account"], "lock or flag") {
		t.Fatal(string(r.Text()))
	}
}

// [O1]: nothing the owner reads, nothing the report can say and nothing the README says speaks of a spare account, and
// what he archives or mutes is one of the chats under test.
func TestNothingSpeaksOfASpareAccount(t *testing.T) {
	t.Parallel()
	spare := regexp.MustCompile(`(?i:spare (account|one)|real people out|nobody real|not used here|you do not use here)|\bSPARE\b`)
	o, opts, _ := start(t)
	r, err := Run(context.Background(), opts)
	if err != nil || !r.AccountSaid {
		t.Fatalf("%v %s", err, r.JSON())
	}
	shown := o.shown()
	if m := spare.FindString(shown); m != "" {
		t.Errorf("shown: %q", m)
	}
	if !strings.Contains(string(r.JSON()), `"ownerConfirmedTheAccountAndTheRisk": true`) {
		t.Error("the confirmation is not in the report")
	}
	if !strings.Contains(shown, "archive one of the chats under test") {
		t.Error("the chat to archive is not one under test")
	}
	// Without an unencrypted chat the owner is asked to archive or mute one, to make a push.
	o, opts, _ = start(t)
	o.fault("noplain")
	opts.only, opts.Restores, opts.SyncStops, opts.IdleFor = steps("changes", "restores", "closing"), 2, 1, 50*time.Millisecond
	if _, err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if s := o.shown(); !strings.Contains(s, "archive or mute one of the chats under test") || spare.MatchString(s) {
		t.Error("the chat to archive or mute is not one under test")
	}
	for w := range allowed {
		if m := spare.FindString(w); m != "" {
			t.Errorf("the report's list: %q", w)
		}
	}
	for _, w := range endings {
		if m := spare.FindString(w); m != "" {
			t.Errorf("an ending: %q", w)
		}
	}
	// The folder's own README, found from the module root (the folder copy and T120-23 allow no parent path).
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		if parent := filepath.Dir(root); parent != root {
			root = parent
		} else {
			t.Fatal("no go.mod above the test")
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if m := spare.FindString(string(readme)); m != "" {
		t.Errorf("README: %q", m)
	}
}
