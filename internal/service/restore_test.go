package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

// object is the session's vault as messenger-hosting/vault.ts keeps it: opaque
// rows, one revision, the same batch recovered once, 1.5 MB a batch.
type object struct {
	mu       sync.Mutex
	rows     map[string]json.RawMessage
	revision int64
	last     string
	posts    int
	cut      int  // the process dies at this commit
	before   bool // before it is applied, or after with its answer lost
	dead     bool
	drop     int // answers lost, with the batch applied, while the process lives on
}

func (o *object) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dead {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/context") {
		_ = json.NewEncoder(w).Encode(vault.Context{Session: session, EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Lease: "lease"})
		return
	}
	if r.Method == http.MethodGet {
		type wire struct {
			Key string          `json:"key"`
			Row json.RawMessage `json:"row"`
		}
		rows := []wire{}
		if r.URL.Query().Get("after") == "" {
			for k, v := range o.rows {
				rows = append(rows, wire{k, v})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": o.revision, "rows": rows, "after": ""})
		return
	}
	body, _ := io.ReadAll(r.Body)
	var batch struct {
		Revision int64 `json:"revision"`
		Rows     []struct {
			Key string          `json:"key"`
			Row json.RawMessage `json:"row"`
		} `json:"rows"`
	}
	_ = json.Unmarshal(body, &batch)
	if len(body) > 1500000 {
		w.WriteHeader(http.StatusConflict)
		return
	}
	same := batch.Revision+1 == o.revision && o.last == string(body)
	if !same && batch.Revision != o.revision {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if !same {
		o.posts++
		if o.cut == o.posts && o.before {
			o.dead = true
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		for _, row := range batch.Rows {
			if string(row.Row) == "null" || len(row.Row) == 0 {
				delete(o.rows, row.Key)
			} else {
				o.rows[row.Key] = row.Row
			}
		}
		o.revision++
		o.last = string(body)
		if o.cut == o.posts {
			o.dead = true
		}
	}
	if o.dead || o.drop > 0 {
		o.drop--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]int64{"revision": o.revision})
}

// meta is Meta's side across restarts: a message is sent until it is acknowledged.
type facebook struct {
	mu    sync.Mutex
	acked map[string]bool
}

func (m *facebook) push(f *fake.Fake, ids []string) {
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	f.PushThread(direct)
	for _, id := range ids {
		m.mu.Lock()
		done := m.acked[id]
		m.mu.Unlock()
		if done {
			continue
		}
		msg := f.MessageIn(direct, id, fake.Text("text of "+id))
		f.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.acked[id] = m.acked[id] || ok
		}})
	}
}

// Criterion 12 with the real vault client: the process stops for good at every commit in turn, before it
// is applied (a torn commit: the revision before stands) and after (its answer is lost). A new process
// restores the account from the vault with no sign-in and every message reaches the backend, in the
// vault's own rows sealed and unnamed.
func TestAForcedStopAtEveryCommit(t *testing.T) {
	ids := []string{"mid.1", "mid.2", "mid.3"}
	restoredAny, asked := 0, 0
	for cut := 1; cut <= 12; cut++ {
		for _, before := range []bool{true, false} {
			name := fmt.Sprintf("commit %d, before %v", cut, before)
			o := &object{rows: map[string]json.RawMessage{}, cut: cut, before: before}
			store := httptest.NewServer(o)
			c := &crm{vault: &memVault{}}
			backend := httptest.NewServer(c)
			fb := &facebook{acked: map[string]bool{}}
			boot := func(f *fake.Fake) (*Service, *httptest.Server) {
				svc := New(Config{AdminToken: admin, CRMOrigin: backend.URL, Log: logx.New(nil), RetryMin: 5 * time.Millisecond, DeliveryRetry: 5 * time.Millisecond, HistoryGap: time.Millisecond,
					Open: func(ctx context.Context, id string) (Vault, error) {
						return vault.Open(ctx, store.Client(), store.URL, admin, id)
					},
					New: func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) { return f, nil }})
				return svc, httptest.NewServer(svc)
			}
			f1 := fake.New(nil)
			f1.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana Canary"))
			svc1, http1 := boot(f1)
			w := &world{svc: svc1, fake: f1, http: http1}
			w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
			w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
			go fb.push(f1, ids)
			deadline := time.Now().Add(250 * time.Millisecond)
			for time.Now().Before(deadline) {
				o.mu.Lock()
				dead := o.dead
				o.mu.Unlock()
				if dead {
					break
				}
				time.Sleep(time.Millisecond)
			}
			svc1.session(session).stop() // the process is gone
			http1.Close()
			o.mu.Lock()
			o.dead, o.cut = false, 0
			signedIn := len(o.rows) > 0
			for k, v := range o.rows {
				if len(k) != 66 || strings.Contains(string(v), "text of") || strings.Contains(string(v), "Ana Canary") {
					t.Fatalf("%s: a row in clear", name)
				}
			}
			o.mu.Unlock()

			f2 := fake.New(nil)
			svc2, http2 := boot(f2)
			svc2.Restore(context.Background(), []string{session})
			sess := svc2.session(session)
			if !signedIn {
				if sess != nil || f2.CallCount("Login")+f2.CallCount("Connect") != 0 {
					t.Fatalf("%s: a sign-in that never finished was started again", name)
				}
				asked++
			} else {
				restoredAny++
				fb.push(f2, ids)
				waitFor(t, name+": every message", func() bool {
					b, _ := json.Marshal(c.deliveries())
					for _, id := range ids {
						if !strings.Contains(string(b), "text of "+id) {
							return false
						}
					}
					return true
				})
				waitFor(t, name+": connected", sess.connected)
				if f2.CallCount("Login") != 0 {
					t.Fatalf("%s: signed in by itself", name)
				}
			}
			svc2.Shutdown()
			http2.Close()
			backend.Close()
			store.Close()
		}
	}
	if restoredAny < 20 || asked == 0 {
		t.Fatalf("%d restores, %d unfinished sign-ins: the cuts did not happen", restoredAny, asked)
	}
}

// A commit whose answers were all lost, though it was applied, must not leave the session unable to commit ever again.
func TestLostCommitAnswersDoNotBlockTheSession(t *testing.T) {
	o := &object{rows: map[string]json.RawMessage{}}
	srv := httptest.NewServer(o)
	defer srv.Close()
	v, err := vault.Open(context.Background(), srv.Client(), srv.URL, admin, session)
	if err != nil {
		t.Fatal(err)
	}
	o.drop = 3
	if err := v.Commit(context.Background(), map[string][]byte{"q:1": []byte("x")}, nil); err == nil {
		t.Fatal("no answer came")
	}
	if err := v.Commit(context.Background(), map[string][]byte{"q:2": []byte("y")}, nil); err != nil {
		t.Fatalf("the next commit: %v", err)
	}
	// A commit that never arrived: the same.
	o.mu.Lock()
	o.dead = true
	o.mu.Unlock()
	_ = v.Commit(context.Background(), map[string][]byte{"q:3": []byte("z")}, nil)
	o.mu.Lock()
	o.dead = false
	o.mu.Unlock()
	if err := v.Commit(context.Background(), map[string][]byte{"q:4": []byte("y")}, nil); err != nil {
		t.Fatalf("the next commit: %v", err)
	}
	// Two revisions on is another writer: never taken over.
	_ = v.Commit(context.Background(), map[string][]byte{"q:5": []byte("y")}, nil)
	o.mu.Lock()
	o.dead = true
	o.mu.Unlock()
	_ = v.Commit(context.Background(), map[string][]byte{"q:6": []byte("y")}, nil)
	o.mu.Lock()
	o.dead = false
	o.revision += 2
	o.mu.Unlock()
	if err := v.Commit(context.Background(), map[string][]byte{"q:7": []byte("y")}, nil); !errors.Is(err, vault.ErrConflict) {
		t.Fatalf("another writer's vault was taken over: %v", err)
	}
}

type movedVault struct{ *memVault }

func (movedVault) Commit(context.Context, map[string][]byte, []string) error {
	return vault.ErrConflict
}

// Edge cases 6.1: a vault that moved on (another container, a disconnect) stops the session at once; it is not a sign-out.
func TestAVaultThatMovedOnStopsTheSession(t *testing.T) {
	w := newWorld(t)
	w.vault.rows = map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1")}
	w.svc.cfg.Open = func(context.Context, string) (Vault, error) { return movedVault{w.vault}, nil }
	w.svc.Restore(context.Background(), []string{session})
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.1", fake.Text("Hello")))
	waitFor(t, "the stop", func() bool { return w.svc.session(session).stopped() && w.fake.CallCount("Close") > 0 })
	if w.fake.CallCount("Logout") != 0 {
		t.Fatal("signed out")
	}
}

// A page of long messages fits the backend's 900 KB body and the vault's 1.5 MB batch.
func TestALongHistoryPageIsSplitBySize(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	page := provider.HistoryPage{ThreadID: direct.ID}
	for i := 0; i < 100; i++ {
		page.Messages = append(page.Messages, w.fake.MessageIn(direct, fmt.Sprintf("mid.%d", i), fake.Text(strings.Repeat("Ж", 32000))))
	}
	w.fake.PushPage(page)
	waitFor(t, "all of it", func() bool {
		n := 0
		for _, d := range w.crm.deliveries() {
			if items, ok := d["items"].([]any); ok {
				n += len(items)
			}
		}
		return n == 100
	})
	for _, d := range w.crm.deliveries() {
		if body, _ := json.Marshal(d); len(body) > 450000 {
			t.Fatalf("a delivery of %d bytes", len(body))
		}
	}
}
