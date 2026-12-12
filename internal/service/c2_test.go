package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/vault"
)

// T65 C2, refused items. This file uses only what the service and its fakes had
// at f84290d4, where every test in it fails.

// backend is Just Bloom's route: it answers with its own verdict header, or plainly, as something in between would.
type backend struct {
	mu     sync.Mutex
	answer func(body string) (status int, code string) // 0: accepted
	reply  string                                      // the accepted answer's body
	bodies []string
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body) // one Read may return part of the body under load
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.answer != nil {
		if status, code := b.answer(string(raw)); status != 0 {
			if code != "" {
				w.Header().Set("X-JustBloom-Delivery", code)
			}
			w.WriteHeader(status)
			return
		}
	}
	b.bodies = append(b.bodies, string(raw))
	w.Header().Set("X-JustBloom-Delivery", "ok")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.reply))
}

func (b *backend) set(f func(string) (int, string)) { b.mu.Lock(); b.answer = f; b.mu.Unlock() }

func (b *backend) took(s string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, body := range b.bodies {
		n += strings.Count(body, s)
	}
	return n
}

func refuse1(text string, status int, code string) func(string) (int, string) {
	return func(body string) (int, string) {
		if strings.Contains(body, text) {
			return status, code
		}
		return 0, ""
	}
}

type c2 struct {
	be    *backend
	vault *memVault
	fake  *fake.Fake
	svc   *Service
	logs  *strings.Builder
	srv   *httptest.Server
}

// c2Tune changes the next world's configuration.
var c2Tune = func(*Config) {}

var signedInRows = func() map[string][]byte {
	return map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1")}
}

func c2World(t *testing.T, rows map[string][]byte, be *backend, prepare ...func(*fake.Fake)) *c2 {
	t.Helper()
	return c2WorldOver(t, &memVault{rows: rows}, be, prepare...)
}

func c2WorldOver(t *testing.T, v *memVault, be *backend, prepare ...func(*fake.Fake)) *c2 {
	t.Helper()
	c := &c2{be: be, vault: v, fake: fake.New(nil), logs: &strings.Builder{}}
	for _, f := range prepare {
		f(c.fake)
	}
	srv := httptest.NewServer(c.be)
	c.srv = srv
	t.Cleanup(srv.Close)
	cfg := Config{AdminToken: admin, CRMOrigin: srv.URL, Log: logx.New(c.logs), RetryMin: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond, DeliveryRetry: 5 * time.Millisecond, HistoryGap: time.Millisecond, Heartbeat: 20 * time.Millisecond,
		Open: func(context.Context, string) (Vault, error) { return c.vault, nil },
		New:  func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) { return c.fake, nil }}
	c2Tune(&cfg)
	c.svc = New(cfg)
	t.Cleanup(c.svc.Shutdown)
	c.svc.Restore(context.Background(), []string{session})
	return c
}

func (c *c2) push(id, text string) {
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	c.fake.PushThread(direct)
	c.fake.PushMessage(c.fake.MessageIn(direct, id, fake.Text(text)))
}

// beats are the heartbeats the operator's side received.
func (b *backend) beats() (out []map[string]any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, body := range b.bodies {
		var d map[string]any
		if json.Unmarshal([]byte(body), &d) == nil && d["type"] == "heartbeat" {
			out = append(out, d)
		}
	}
	return
}

func (b *backend) counted(field string, want any) bool {
	beats := b.beats()
	if len(beats) == 0 {
		return false
	}
	intake, _ := beats[len(beats)-1]["intake"].(map[string]any)
	return intake != nil && fmt.Sprint(intake[field]) == fmt.Sprint(want)
}

const canaryText = "canary text of a refused message"

// A 400 and a 413 from Just Bloom's own route: kept in the vault, off the live queue, counted, and the chat goes on.
func TestARefusedItemIsKeptCountedAndOutOfTheWay(t *testing.T) {
	for status, code := range map[int]string{400: "invalid_delivery", 413: "too_large"} {
		be := &backend{}
		c := c2World(t, signedInRows(), be)
		be.set(refuse1(canaryText, status, code))
		c.push("mid.1", canaryText)
		waitFor(t, "the chat's cursor, moved with the set-aside", func() bool { return strings.Contains(c.vault.dump(), "c:200000000000001=") })
		c.push("mid.2", "the next one")
		waitFor(t, "the next message of the chat", func() bool { return be.took("the next one") == 1 })
		waitFor(t, "the queue to be empty", func() bool {
			return !strings.Contains(c.vault.dump(), "\nq:") && !strings.HasPrefix(c.vault.dump(), "q:")
		})
		if !strings.Contains(c.vault.dump(), canaryText) {
			t.Fatalf("%d: the refused item is gone", status)
		}
		waitFor(t, "the count", func() bool { return be.counted("setAside", 1) })
		beats, _ := json.Marshal(be.beats())
		for _, out := range []string{string(beats), c.logs.String()} {
			if strings.Contains(out, "canary") || strings.Contains(out, "Carla") || strings.Contains(out, "200000000000001") {
				t.Fatalf("%d: the count says whose or what: %s", status, out)
			}
		}
		// A fixed release starts: it is delivered, and no longer counted.
		c.svc.Shutdown()
		be.set(nil)
		next := c2World(t, c.vault.rows, be)
		waitFor(t, "the delivery after the fix", func() bool { return be.took(canaryText) == 1 })
		waitFor(t, "the count to clear", func() bool { return be.counted("setAside", 0) })
		if strings.Contains(next.vault.dump(), canaryText) {
			t.Fatalf("%d: delivered and still set aside", status)
		}
	}
}

// Anything that is not from Just Bloom's own route says nothing about the item: it is retried until it lands.
func TestAnAnswerFromSomethingInBetweenIsRetried(t *testing.T) {
	for _, status := range []int{200, 204, 302, 400, 403, 404, 409, 413, 422, 429, 500, 502, 503} {
		be := &backend{}
		c := c2World(t, signedInRows(), be)
		be.set(func(string) (int, string) { return status, "" })
		c.push("mid.1", canaryText)
		waitFor(t, fmt.Sprint(status, " queued"), func() bool { return strings.Contains(c.vault.dump(), canaryText) })
		time.Sleep(60 * time.Millisecond)
		if c.svc.session(session).stopped() || c.fake.CallCount("Logout") != 0 {
			t.Fatalf("%d from a proxy stopped the session", status)
		}
		be.set(nil)
		waitFor(t, fmt.Sprint(status, " delivered"), func() bool { return be.took(canaryText) == 1 })
	}
	// And a verdict with a status it does not belong to is not one.
	be := &backend{}
	c := c2World(t, signedInRows(), be)
	be.set(func(string) (int, string) { return 502, "ok" })
	c.push("mid.1", canaryText)
	time.Sleep(80 * time.Millisecond)
	be.set(nil)
	waitFor(t, "delivered", func() bool { return be.took(canaryText) == 1 })
}

// A stop between setting an item aside and taking it off the queue: there is
// no between. With the real vault client, the process dies at every commit in
// turn, before it is applied and after. After a fix every message has arrived.
func TestAStopWhileSettingAsideLosesNothing(t *testing.T) {
	stops := 0
	for cut := 1; cut <= 8; cut++ {
		for _, before := range []bool{true, false} {
			name := fmt.Sprintf("commit %d, before %v", cut, before)
			o := &object{rows: map[string]json.RawMessage{}}
			store := httptest.NewServer(o)
			be := &backend{}
			crm := httptest.NewServer(be)
			be.set(refuse1(canaryText, 400, "invalid_delivery"))
			open := func(ctx context.Context, id string) (Vault, error) {
				return vault.Open(ctx, store.Client(), store.URL, admin, id)
			}
			seed, err := open(context.Background(), session)
			if err != nil {
				t.Fatal(err)
			}
			if err := seed.Commit(context.Background(), signedInRows(), nil); err != nil {
				t.Fatal(err)
			}
			boot := func() (*Service, *fake.Fake) {
				f := fake.New(nil)
				svc := New(Config{AdminToken: admin, CRMOrigin: crm.URL, Log: logx.New(nil), RetryMin: 5 * time.Millisecond, DeliveryRetry: 5 * time.Millisecond, Heartbeat: time.Hour, Open: open,
					New: func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) { return f, nil }})
				return svc, f
			}
			svc1, f1 := boot()
			svc1.Restore(context.Background(), []string{session})
			o.mu.Lock()
			o.cut, o.before = o.posts+cut, before
			o.mu.Unlock()
			fb := &facebook{acked: map[string]bool{}}
			push := func(f *fake.Fake) {
				direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
				f.PushThread(direct)
				for id, text := range map[string]string{"mid.1": canaryText, "mid.2": "a good one"} {
					fb.mu.Lock()
					done := fb.acked[id]
					fb.mu.Unlock()
					if done {
						continue
					}
					msg := f.MessageIn(direct, id, fake.Text(text))
					f.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) {
						fb.mu.Lock()
						defer fb.mu.Unlock()
						fb.acked[id] = fb.acked[id] || ok
					}})
				}
			}
			push(f1)
			for i := 0; i < 80; i++ {
				o.mu.Lock()
				dead := o.dead
				o.mu.Unlock()
				if dead {
					stops++
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			svc1.session(session).stop()
			o.mu.Lock()
			o.dead, o.cut = false, 0
			o.mu.Unlock()
			// What Meta was told it can forget is in the vault (or was delivered), and nowhere twice.
			again, err := open(context.Background(), session)
			for i := 0; i < 100 && err != nil; i++ { // this machine may be out of local ports for a moment
				time.Sleep(50 * time.Millisecond)
				again, err = open(context.Background(), session)
			}
			if err != nil {
				t.Fatal(name, err)
			}
			rows, err := again.Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			copies := 0
			for _, v := range rows {
				copies += strings.Count(string(v), canaryText)
			}
			fb.mu.Lock()
			acked := fb.acked["mid.1"]
			fb.mu.Unlock()
			if acked && copies != 1 {
				t.Fatalf("%s: acknowledged, and %d copies in the vault", name, copies)
			}
			be.set(nil) // the fix
			svc2, f2 := boot()
			svc2.Restore(context.Background(), []string{session})
			push(f2)
			waitFor(t, name+": both messages", func() bool { return be.took(canaryText) >= 1 && be.took("a good one") >= 1 })
			svc2.Shutdown()
			crm.Close()
			store.Close()
		}
	}
	if stops < 6 {
		t.Fatalf("only %d stops happened", stops)
	}
}

// A recording Just Bloom refuses is not "no longer available": the message is kept and tried again.
func TestARefusedRecordingIsKept(t *testing.T) {
	be := &backend{}
	c := c2World(t, signedInRows(), be)
	voice := []byte("OggS canary recording")
	c.fake.AddMedia("v1", voice, "audio/ogg")
	be.set(refuse1("canary recording", 400, "invalid_media"))
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	c.fake.PushThread(direct)
	c.fake.PushMessage(c.fake.MessageIn(direct, "mid.v", fake.Voice("v1", int64(len(voice)), "audio/ogg")))
	c.push("mid.2", "the next one")
	waitFor(t, "the next message", func() bool { return be.took("the next one") == 1 })
	waitFor(t, "the count", func() bool { return be.counted("setAside", 1) })
	if be.took("no longer available") != 0 {
		t.Fatal("the message says Meta no longer has it")
	}
	c.svc.Shutdown()
	be.set(nil)
	c2World(t, c.vault.rows, be, func(f *fake.Fake) { f.AddMedia("v1", voice, "audio/ogg") })
	waitFor(t, "the recording after the fix", func() bool { return be.took("canary recording") == 1 && be.counted("setAside", 0) })
}

// "A row that cannot be opened stops nothing else": the rest loads and runs, and it is counted in setAside.
func TestARowThatCannotBeOpenedIsCountedAndTheRestLoads(t *testing.T) {
	be := &backend{}
	c := c2WorldOver(t, &memVault{rows: signedInRows(), opened: []string{"a-hashed-key"}}, be)
	waitFor(t, "the count", func() bool { return be.counted("setAside", 1) })
	c.push("m1", "after the row that did not open")
	waitFor(t, "a delivery", func() bool { return be.took("after the row that did not open") == 1 })
}

// A queue row nobody can read is not skipped: it stays, and is counted.
func TestAnUnreadableQueueRowIsCounted(t *testing.T) {
	rows := signedInRows()
	rows["q:000001"] = []byte("{damaged")
	rows["s:in:000001"] = []byte("{damaged too")
	be := &backend{}
	c := c2World(t, rows, be)
	waitFor(t, "the count", func() bool { return be.counted("setAside", 2) })
	if !strings.Contains(c.vault.dump(), "={damaged\n") || !strings.Contains(c.vault.dump(), "{damaged too") {
		t.Fatal("thrown away")
	}
}
