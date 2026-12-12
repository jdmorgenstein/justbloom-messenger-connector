package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
)

const (
	admin   = "admin-token-for-tests-0123456789abcdef0123"
	session = "aaaaaaaa-aaaa-4aaa-8aaa-000000000001"
	token   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

// memVault is a vault in memory: every committed batch is kept, and commits can be made to fail.
type memVault struct {
	mu      sync.Mutex
	rows    map[string][]byte
	fail    int
	commits []string
	opened  []string // keys of rows that did not open (vault.Client.Unopened)
}

func (v *memVault) Unopened() []string { return v.opened }

func (v *memVault) Load(context.Context) (map[string][]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string][]byte{}
	for k, val := range v.rows {
		out[k] = val
	}
	return out, nil
}

func (v *memVault) Commit(_ context.Context, puts map[string][]byte, dels []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail > 0 {
		v.fail--
		return errors.New("vault down")
	}
	if v.rows == nil {
		v.rows = map[string][]byte{}
	}
	for k, val := range puts {
		v.rows[k] = val
		v.commits = append(v.commits, "put "+k)
	}
	for _, k := range dels {
		delete(v.rows, k)
		v.commits = append(v.commits, "del "+k)
	}
	return nil
}

func (v *memVault) arm(n int) { v.mu.Lock(); v.fail = n; v.mu.Unlock() }

func (v *memVault) dump() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var b strings.Builder
	for k, val := range v.rows {
		b.WriteString(k + "=" + string(val) + "\n")
	}
	return b.String()
}

type crm struct {
	mu      sync.Mutex
	got     []map[string]any
	status  int
	refused int
	vault   *memVault
	answer  func(path, body string) (status int, code string) // 0: as usual; code "": not from Just Bloom's own route
	queued  []bool                                            // whether the vault held a q: row when each delivery arrived
}

func (c *crm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var d map[string]any
	_ = json.Unmarshal(body, &d)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answer != nil {
		if status, code := c.answer(r.URL.Path, string(body)); status != 0 {
			if code != "" {
				w.Header().Set("X-JustBloom-Delivery", code)
			}
			w.WriteHeader(status)
			c.refused++
			return
		}
	}
	if c.status != 0 {
		w.Header().Set("X-JustBloom-Delivery", map[int]string{400: "invalid_delivery", 404: "unknown_session", 409: "authority_changed", 413: "too_large", 503: "unavailable"}[c.status])
		w.WriteHeader(c.status)
		c.refused++
		return
	}
	w.Header().Set("X-JustBloom-Delivery", "ok")
	if strings.Contains(r.URL.Path, "/media/") {
		w.WriteHeader(http.StatusOK)
		return
	}
	if d["type"] != "heartbeat" { // a heartbeat goes past the queue
		c.queued = append(c.queued, strings.Contains(c.vault.dump(), "q:"))
	}
	c.got = append(c.got, d)
	w.WriteHeader(http.StatusOK)
}

func (c *crm) set(status int) { c.mu.Lock(); c.status = status; c.mu.Unlock() }

func (c *crm) deliveries() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.got...)
}

type world struct {
	svc   *Service
	fake  *fake.Fake
	vault *memVault
	crm   *crm
	logs  *bytes.Buffer
	http  *httptest.Server
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{vault: &memVault{}, logs: &bytes.Buffer{}}
	w.fake = fake.New(fake.NewClock(time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)))
	w.crm = &crm{vault: w.vault}
	backend := httptest.NewServer(w.crm)
	t.Cleanup(backend.Close)
	w.svc = New(Config{
		AdminToken: admin, CRMOrigin: backend.URL, Log: logx.New(w.logs),
		RetryMin: 10 * time.Millisecond, DeliveryRetry: 10 * time.Millisecond, HistoryGap: 5 * time.Millisecond,
		Open: func(context.Context, string) (Vault, error) { return w.vault, nil },
		New: func(context.Context, string, map[string][]byte, Vault) (provider.Provider, error) {
			return w.fake, nil
		},
	})
	w.http = httptest.NewServer(w.svc)
	t.Cleanup(w.http.Close)
	t.Cleanup(w.svc.Shutdown)
	return w
}

func (w *world) call(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, w.http.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (w *world) signIn(t *testing.T) {
	t.Helper()
	w.fake.ScriptLogin(fake.PasswordStep(), fake.ChooseStep(provider.MethodApp), fake.CodeStep(provider.CodeApp, false), fake.Done("100000000000001", "Ana Advocate"))
	if code, ans := w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token}); code != 200 || ans["state"] != "waiting_password" {
		t.Fatalf("put: %d %v", code, ans)
	}
	if _, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "canary.user@example.test", "password": "CanaryPass-1!"}); ans["state"] != "waiting_choice" {
		t.Fatalf("password: %v", ans)
	}
	if _, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "choose", "method": "app"}); ans["state"] != "waiting_code" {
		t.Fatalf("choose: %v", ans)
	}
	if _, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "code", "code": "773155"}); ans["state"] != "ready" {
		t.Fatalf("code: %v", ans)
	}
}

// Criteria 3, 5 and 10: the steps, the commit of the login before "ready", and no secret anywhere.
func TestSignInCommitsBeforeReadyAndKeepsNoSecret(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	rows := w.vault.dump()
	for _, want := range []string{"s:account=", "s:token="} {
		if !strings.Contains(rows, want) {
			t.Fatalf("vault lacks %s", want)
		}
	}
	waitFor(t, "the ready delivery", func() bool { return len(w.crm.deliveries()) > 0 })
	d := w.crm.deliveries()[0]
	if d["type"] != "state" || d["state"] != "ready" {
		t.Fatalf("first delivery %v", d)
	}
	for _, secret := range []string{"canary.user@example.test", "CanaryPass-1!", "773155"} {
		for _, text := range []string{rows, w.logs.String()} {
			if strings.Contains(text, secret) {
				t.Fatalf("leaked %q", secret)
			}
		}
	}
	if n := len(w.fake.ForbiddenCalls()); n != 0 {
		t.Fatalf("%d read-receipt, typing or presence calls", n)
	}
}

// Criterion 10: three failed commits sign the new device out and end the sign-in with other.
func TestThreeFailedCommitsSignTheDeviceOut(t *testing.T) {
	w := newWorld(t)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.vault.fail = 3
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
	if ans["state"] != "closed" || ans["error"] != "other" {
		t.Fatalf("want closed/other, got %v", ans)
	}
	if !w.fake.LoggedOut() {
		t.Fatal("the new device was not signed out")
	}
}

// T65 C2 and criterion 13: direct chats only; every item is in the vault before it is posted and leaves after a 2xx.
func TestDeliveriesAreQueuedInTheVaultFirst(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	group := provider.Thread{ID: "300", Type: provider.ThreadGroup, Folder: provider.FolderInbox, PeerKind: provider.PeerPerson}
	w.fake.PushThread(direct)
	w.fake.PushThread(group)
	w.fake.PushMessage(w.fake.MessageIn(group, "mid.g1", fake.Text("group secret")))
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.1", fake.Text("Hello")))
	waitFor(t, "the message delivery", func() bool {
		for _, d := range w.crm.deliveries() {
			if d["type"] == "messages" {
				return true
			}
		}
		return false
	})
	waitFor(t, "the queue to empty", func() bool { return !strings.Contains(w.vault.dump(), "q:") })
	for i, q := range w.crm.queued {
		if !q {
			t.Fatalf("delivery %d arrived with no q: row in the vault", i)
		}
	}
	all, _ := json.Marshal(w.crm.deliveries())
	if strings.Contains(string(all), "group secret") || strings.Contains(w.vault.dump(), "group secret") {
		t.Fatal("a group message left the connector")
	}
	if !strings.Contains(string(all), "200000000000001:mid.1") {
		t.Fatalf("no remote id <thread>:<message>: %s", all)
	}
}

// Edge cases 7.2: a 409 stops the session; the item stays in the vault.
func TestA409StopsTheSession(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return strings.Contains(w.vault.dump(), "s:accepted") })
	w.crm.set(http.StatusConflict)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.1", fake.Text("Hello")))
	waitFor(t, "the session to stop", func() bool { return w.svc.session(session).stopped() })
	if !strings.Contains(w.vault.dump(), "q:") {
		t.Fatal("the refused item left the vault")
	}
	if w.fake.CallCount("Logout") != 0 {
		t.Fatal("an account the backend had taken was signed out")
	}
}

// Case 12.9: a restore that would need a sign-in is never answered by itself: signed_out.
func TestARestoreThatNeedsASignInReportsSignedOut(t *testing.T) {
	w := newWorld(t)
	w.vault.rows = map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1")}
	w.fake.ScriptConnect(&provider.LoginError{Code: provider.ErrCodeTokenInvalidated})
	w.svc.Restore(context.Background(), []string{session})
	waitFor(t, "the signed_out delivery", func() bool {
		for _, d := range w.crm.deliveries() {
			if d["type"] == "state" && d["state"] == "signed_out" {
				return true
			}
		}
		return false
	})
	if w.fake.CallCount("Login") != 0 {
		t.Fatal("a restore started a sign-in by itself")
	}
}

// Criterion 19: a send answers its pending id; "sent" carries the request id; nothing is retried.
func TestASendAnswersOnceAndMapsTheFinalID(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.fake.ScriptSend(fake.SendReply{Result: provider.SendResult{ThreadID: "200000000000001", MessageID: "mid.offline1"}})
	clientID := "11111111-1111-4111-8111-111111111111"
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/messages", map[string]string{"clientId": clientID, "peerId": "200000000000001", "body": "On its way"})
	if ans["state"] != "accepted" || ans["pendingId"] != "200000000000001:mid.offline1" {
		t.Fatalf("send: %v", ans)
	}
	w.fake.PushSent("200000000000001", "mid.offline1", "mid.final1")
	waitFor(t, "the sent delivery", func() bool {
		for _, d := range w.crm.deliveries() {
			if d["type"] == "sent" && d["clientId"] == clientID && d["finalId"] == "200000000000001:mid.final1" {
				return true
			}
		}
		return false
	})
	if n := w.fake.CallCount("Send"); n != 1 {
		t.Fatalf("%d sends", n)
	}
}

// Criterion 22: DELETE signs out and answers whether Facebook confirmed it.
func TestDeleteSignsOut(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.fake.SetLogout(false, nil)
	_, ans := w.call(t, http.MethodDelete, "/sessions/"+session, nil)
	if ans["remoteStopped"] != false || w.fake.CallCount("Logout") != 1 {
		t.Fatalf("delete: %v", ans)
	}
	if w.svc.Admitted() != 0 {
		t.Fatal("the session stayed admitted")
	}
}

func TestOnlyTheAdminTokenIsAnswered(t *testing.T) {
	w := newWorld(t)
	req, _ := http.NewRequest(http.MethodGet, w.http.URL+"/health", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d", resp.StatusCode)
	}
	if code, ans := w.call(t, http.MethodGet, "/health", nil); code != 200 || ans["ok"] != true {
		t.Fatalf("health: %d %v", code, ans)
	}
}
