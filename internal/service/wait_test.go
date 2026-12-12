package service

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func (w *world) connects() int { return w.fake.CallCount(fake.CallConnect) }

func (w *world) waitRow() (r waiting, ok bool) {
	rows, _ := w.vault.Load(context.Background())
	value, ok := rows[waitRow]
	_ = json.Unmarshal(value, &r)
	return r, ok
}

// timed is a world whose clock is the fake's, and whose steps are short.
func timed(t *testing.T) *world {
	w := newWorld(t)
	w.svc.cfg.Now = w.fake.Clock().Now
	w.svc.cfg.TickEvery = 5 * time.Millisecond
	w.svc.cfg.MinFullReconnect = time.Millisecond
	return w
}

// 6.3, criterion 12: after a 402 the connection is closed, and no connect is made before its time, also after a restart.
// Nothing needs a person, and a reply is not sent meanwhile.
func TestATemporaryBanWaitsItsTime(t *testing.T) {
	w := timed(t)
	w.signIn(t)
	w.fake.Push(provider.Event{Kind: provider.EventWait, Wait: 2 * time.Hour})
	waitFor(t, "the row", func() bool { _, ok := w.waitRow(); return ok })
	if r, _ := w.waitRow(); r.Until != w.fake.Clock().Now().Add(2*time.Hour).UnixMilli() {
		t.Fatalf("%+v", r)
	}
	waitFor(t, "the close", func() bool { return w.fake.CallCount("Close") > 0 })
	n := w.connects()
	w.fake.Push(provider.Event{Kind: provider.EventReconnect})
	w.fake.Clock().Advance(119 * time.Minute)
	time.Sleep(100 * time.Millisecond)
	if w.connects() != n || w.get(t)["state"] != "ready" || w.svc.session(session).connected() {
		t.Fatal("it connected before its time, or says that it is connected", w.connects(), n)
	}
	// A start in between does not shorten it.
	w.svc.Shutdown()
	w.svc.drop(session)
	w.svc.Restore(context.Background(), []string{session})
	time.Sleep(100 * time.Millisecond)
	if w.connects() != n {
		t.Fatal("a restart connected before its time")
	}
	w.fake.Clock().Advance(time.Minute + time.Second)
	waitFor(t, "the connect after its time", func() bool { return w.connects() == n+1 && w.svc.session(session).connected() })
}

// 8.4: with no time given 30 minutes, and 6 hours for a second in 24 hours. A rate limit at a connect is one too.
func TestALimitWithNoTimeWaits(t *testing.T) {
	for name, again := range map[string]func(*world){
		"a ban": func(w *world) { w.fake.Push(provider.Event{Kind: provider.EventWait}) },
		"a rate limit at connect": func(w *world) {
			w.fake.ScriptConnect(&provider.LoginError{Code: provider.ErrCodeRateLimited})
			w.fake.Push(provider.Event{Kind: provider.EventReconnect})
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := timed(t)
			w.signIn(t)
			for i, want := range []time.Duration{30 * time.Minute, 6 * time.Hour, 6 * time.Hour, 30 * time.Minute} {
				if i == 3 {
					w.fake.Clock().Advance(25 * time.Hour) // the last one is longer ago than a day
					time.Sleep(50 * time.Millisecond)
				}
				before, n := w.fake.Clock().Now(), w.connects()
				again(w)
				waitFor(t, "the wait", func() bool { r, _ := w.waitRow(); return r.Until == before.Add(want).UnixMilli() })
				refused := w.connects() - n
				w.fake.Clock().Advance(want - time.Second)
				time.Sleep(60 * time.Millisecond)
				if w.connects() != n+refused || w.get(t)["state"] != "ready" {
					t.Fatalf("%d: %d connects, %v", i, w.connects()-n, w.get(t)["state"])
				}
				w.fake.Clock().Advance(2 * time.Second)
				waitFor(t, "the connect", func() bool { return w.connects() == n+refused+1 && w.svc.session(session).connected() })
			}
		})
	}
}

// "One that cannot be opened counts as 30 minutes from the start", and a longer wait is not shortened by a shorter one.
func TestAWaitThatCannotBeReadIsHalfAnHour(t *testing.T) {
	w := timed(t)
	w.signIn(t)
	w.svc.Shutdown()
	w.svc.drop(session)
	_ = w.vault.Commit(context.Background(), map[string][]byte{waitRow: []byte("{")}, nil)
	n := w.connects()
	w.svc.Restore(context.Background(), []string{session})
	w.fake.Clock().Advance(30*time.Minute - time.Second)
	time.Sleep(80 * time.Millisecond)
	if w.connects() != n {
		t.Fatal("it connected")
	}
	w.fake.Clock().Advance(2 * time.Second)
	waitFor(t, "the connect", func() bool { return w.connects() == n+1 })
	until := w.fake.Clock().Now().Add(24 * time.Hour).UnixMilli()
	w.fake.Push(provider.Event{Kind: provider.EventWait, Wait: 24 * time.Hour})
	waitFor(t, "the long one", func() bool { r, _ := w.waitRow(); return r.Until == until })
	w.svc.session(session).pause(time.Minute)
	if r, _ := w.waitRow(); r.Until != until {
		t.Fatal("a shorter wait ended the longer one")
	}
}

// A vault that takes nothing does not let it connect, and takes the row once it can.
func TestAWaitIsKeptOnceTheVaultTakesIt(t *testing.T) {
	w := timed(t)
	w.signIn(t)
	n := w.connects()
	w.vault.arm(3)
	w.fake.Push(provider.Event{Kind: provider.EventWait, Wait: time.Hour})
	time.Sleep(50 * time.Millisecond)
	if _, ok := w.waitRow(); ok || w.connects() != n {
		t.Fatal("the vault took it, or it connected", ok, w.connects())
	}
	waitFor(t, "the row", func() bool { _, ok := w.waitRow(); return ok })
}

// While it waits the backup is not read either.
func TestTheImportWaitsToo(t *testing.T) {
	w := timed(t)
	sess := &Session{svc: w.svc, prov: w.fake}
	sess.ctx, sess.cancel = context.WithCancel(context.Background())
	defer sess.cancel()
	sess.wait = waiting{Until: w.fake.Clock().Now().Add(time.Hour).UnixMilli()}
	go sess.importHistory()
	time.Sleep(60 * time.Millisecond)
	if w.fake.CallCount(fake.CallThreads) != 0 {
		t.Fatal("the backup was asked")
	}
}

// slow is a provider whose second connect takes until the test lets it.
type slow struct {
	*fake.Fake
	n       atomic.Int32
	in, out chan struct{}
	up      atomic.Bool
}

func (s *slow) Connect(ctx context.Context) error {
	if s.n.Add(1) == 2 {
		close(s.in)
		<-s.out
	}
	s.up.Store(true)
	return s.Fake.Connect(ctx)
}

func (s *slow) Close() { s.up.Store(false); s.Fake.Close() }

// Security "Can wait" 1: a stop or a wait that comes during a reconnect is not undone by it.
func TestAStopDuringAReconnectStays(t *testing.T) {
	for _, ev := range []provider.Event{{Kind: provider.EventStopped, Stop: provider.StopCheckNeeded}, {Kind: provider.EventWait, Wait: time.Hour}} {
		w := timed(t)
		s := &slow{Fake: w.fake, in: make(chan struct{}), out: make(chan struct{})}
		w.svc.cfg.New = func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) { return s, nil }
		w.signIn(t)
		w.fake.Push(provider.Event{Kind: provider.EventReconnect})
		<-s.in
		w.fake.Push(ev)
		sess := w.svc.session(session)
		waitFor(t, "the stop", func() bool { return sess.mustWait() > 0 || w.get(t)["state"] == "check_needed" })
		close(s.out)
		time.Sleep(100 * time.Millisecond)
		if s.up.Load() || sess.connected() || s.n.Load() != 2 {
			t.Fatalf("%s: connected %v, says %v, %d connects", ev.Kind, s.up.Load(), sess.connected(), s.n.Load())
		}
		_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/messages", map[string]string{"clientId": "aaaaaaaa-aaaa-4aaa-8aaa-000000000009", "peerId": "200000000000001", "body": "x"})
		if ans["state"] != "failed" || strings.Contains(strings.Join(sentTo(w), ","), "x") {
			t.Fatal(ans)
		}
	}
}

func sentTo(w *world) (out []string) {
	for _, c := range w.fake.Calls() {
		if c.Method == fake.CallSend {
			out = append(out, c.Detail)
		}
	}
	return
}
