package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func (w *world) post(t *testing.T, body map[string]string) map[string]any {
	t.Helper()
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/sign-in", body)
	return ans
}

func (w *world) get(t *testing.T) map[string]any {
	t.Helper()
	_, ans := w.call(t, http.MethodGet, "/sessions/"+session, nil)
	return ans
}

func (c *crm) find(ok func(map[string]any) bool) (map[string]any, bool) {
	for _, d := range c.deliveries() {
		if ok(d) {
			return d, true
		}
	}
	return nil, false
}

func kind(k string) func(map[string]any) bool {
	return func(d map[string]any) bool { return d["type"] == k }
}

// Criterion 5: approval on another device completes by itself; denied ends; "try another way" leaves the wait.
func TestApprovalOnAnotherDevice(t *testing.T) {
	for _, how := range []string{"approve", "deny", "another"} {
		w := newWorld(t)
		w.fake.ScriptLogin(fake.PasswordStep(), fake.ApprovalStep(true), fake.Awaiting(fake.Done("100000000000001", "Ana")), fake.CodeStep(provider.CodeSMS, false))
		w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
		if ans := w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"}); ans["state"] != "waiting_approval" || ans["anotherWay"] != true {
			t.Fatalf("%v", ans)
		}
		waitFor(t, "the wait to start", func() bool { return w.fake.CallCount("Login") == 3 })
		switch how {
		case "approve":
			w.fake.Approve()
			waitFor(t, "ready", func() bool { return w.get(t)["state"] == "ready" })
		case "deny":
			w.fake.Deny()
			waitFor(t, "not approved", func() bool { a := w.get(t); return a["state"] == "closed" && a["error"] == "not_approved" })
		case "another":
			if ans := w.post(t, map[string]string{"step": "another_way"}); ans["state"] != "waiting_code" || ans["codeKind"] != "sms" {
				t.Fatalf("%v", ans)
			}
			w.fake.Approve()
			time.Sleep(50 * time.Millisecond)
			if ans := w.get(t); ans["state"] != "waiting_code" {
				t.Fatalf("a late approval of an abandoned wait changed the step: %v", ans)
			}
		}
	}
}

// Edge cases 6.2: an event is acknowledged only after its item is in the vault; a failed commit is a refusal, and nothing is lost or doubled.
func TestAnEventIsAcknowledgedOnlyAfterItsCommit(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	msg := w.fake.MessageIn(direct, "mid.ack", fake.Text("Hello"))
	push := func() bool {
		done := make(chan bool, 1)
		w.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
		return <-done
	}
	waitFor(t, "ready", func() bool { _, ok := w.crm.find(kind("state")); return ok })
	w.crm.set(http.StatusServiceUnavailable)
	w.vault.arm(1)
	if push() {
		t.Fatal("acknowledged although its commit failed")
	}
	if strings.Contains(w.vault.dump(), "mid.ack") {
		t.Fatal("a failed commit left a row")
	}
	if !push() {
		t.Fatal("refused although its commit landed")
	}
	if !strings.Contains(w.vault.dump(), "mid.ack") {
		t.Fatal("acknowledged with no row in the vault")
	}
}

// Criterion 12, 6.1: after a stop at any point, the queue and the cursors come back from the vault.
func TestAForcedStopLosesNothing(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return strings.Contains(w.vault.dump(), "s:accepted") })
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.1", fake.Text("One")))
	waitFor(t, "the cursor", func() bool { return strings.Contains(w.vault.dump(), "c:200000000000001") })
	w.crm.set(http.StatusServiceUnavailable)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.2", fake.Text("Two")))
	waitFor(t, "the queued item", func() bool { return strings.Contains(w.vault.dump(), "mid.2") })
	w.svc.session(session).stop() // no goodbye: the process is gone
	w.svc.drop(session)
	w.crm.set(0)
	w.svc.Restore(context.Background(), []string{session})
	waitFor(t, "the item after the restore", func() bool {
		b, _ := json.Marshal(w.crm.deliveries())
		return strings.Contains(string(b), "mid.2") && !strings.Contains(w.vault.dump(), "q:")
	})
	waitFor(t, "the cursors", func() bool { return len(w.fake.Cursors()) == 1 })
	if w.fake.CallCount("Login") != 4 {
		t.Fatalf("a restore signed in again: %d logins", w.fake.CallCount("Login"))
	}
}

// 6.3: a dropped connection or a slow Meta is retried by itself and never shown; only a lost sign-in needs a person.
func TestARestoreRetriesWhatIsNotASignIn(t *testing.T) {
	w := newWorld(t)
	w.vault.rows = map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1")}
	w.fake.ScriptConnect(provider.ErrUnreachable, &provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}, nil)
	w.svc.Restore(context.Background(), []string{session})
	waitFor(t, "the third try", func() bool { return w.fake.CallCount("Connect") == 3 && w.svc.session(session).connected() })
	if _, ok := w.crm.find(func(d map[string]any) bool { return d["state"] == "signed_out" }); ok {
		t.Fatal("a dropped connection was reported as a sign-out")
	}
	for code, want := range map[provider.LoginErrorCode]string{provider.ErrCodeCheckpoint: "check_needed", provider.ErrCodeAccountSuspended: "blocked"} {
		v := newWorld(t)
		v.vault.rows = map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1")}
		v.fake.ScriptConnect(&provider.LoginError{Code: code})
		v.svc.Restore(context.Background(), []string{session})
		waitFor(t, want, func() bool {
			_, ok := v.crm.find(func(d map[string]any) bool { return d["state"] == want })
			return ok
		})
		time.Sleep(60 * time.Millisecond)
		if n := v.fake.CallCount("Connect"); n != 1 {
			t.Fatalf("%s: %d connects, the retries did not stop", want, n)
		}
	}
}

// 6.3: full reconnects of one account are at least MinFullReconnect apart.
func TestFullReconnectsAreSpacedOut(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.MinFullReconnect = 400 * time.Millisecond
	w.signIn(t)
	w.fake.Push(provider.Event{Kind: provider.EventReconnect})
	time.Sleep(150 * time.Millisecond)
	w.fake.Push(provider.Event{Kind: provider.EventReconnect})
	if n := w.fake.CallCount("Connect"); n != 1 {
		t.Fatalf("reconnected at once (%d connects)", n)
	}
	waitFor(t, "the reconnect", func() bool { return w.fake.CallCount("Connect") == 2 })
}

// Cases 7 and 12.14: an account the backend never took is signed out again; one it had taken is only stopped.
func TestARefusedAccountIsSignedOut(t *testing.T) {
	w := newWorld(t)
	w.crm.set(http.StatusConflict)
	w.signIn(t)
	waitFor(t, "the sign-out", func() bool { return w.fake.CallCount("Logout") == 1 })
}

// Criterion 14: pages of at most 100, one request at a time, spaced, live first, progress committed with each page, resumed after a stop.
func TestTheHistoryImport(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.PINStep = true // the kept PIN code (T194)
	w.svc.cfg.HistoryGap = 30 * time.Millisecond
	w.fake.Secure().SetBackup(true)
	w.fake.Secure().ScriptPIN(fake.WrongPIN(9), fake.RightPIN())
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	group := provider.Thread{ID: "300", Type: provider.ThreadEncryptedOverWAGroup, Folder: provider.FolderInbox, Encrypted: true}
	pages := func(th provider.Thread, n int) (out []provider.HistoryPage) {
		for i := 0; i < n; i++ {
			p := provider.HistoryPage{Before: string(rune('a' + i))}
			for j := 0; j < 100; j++ {
				p.Messages = append(p.Messages, w.fake.MessageIn(th, th.ID+"."+string(rune('a'+i))+"."+strings.Repeat("x", j+1), fake.Text("h")))
			}
			out = append(out, p)
		}
		return
	}
	w.fake.Secure().AddThread(direct, pages(direct, 3)...)
	w.fake.Secure().AddThread(group, pages(group, 1)...)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	if ans := w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"}); ans["state"] != "connected_pin" {
		t.Fatalf("%v", ans)
	}
	if ans := w.post(t, map[string]string{"step": "pin", "pin": "111111"}); ans["error"] != "wrong_pin" || ans["pinTriesLeft"] != float64(9) {
		t.Fatalf("%v", ans)
	}
	if w.fake.CallCount("FetchPage") != 0 {
		t.Fatal("history was read before the PIN was accepted")
	}
	w.post(t, map[string]string{"step": "pin", "pin": "222222"})
	waitFor(t, "the first page", func() bool { return w.fake.CallCount("FetchPage") >= 1 })
	w.fake.PushThread(direct)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.live", fake.Text("live")))
	waitFor(t, "the end", func() bool {
		return strings.Contains(w.vault.dump(), `"ended":true`) && !strings.Contains(w.vault.dump(), "q:")
	})
	items, live := map[string]int{}, false
	for _, d := range w.crm.deliveries() {
		if d["type"] != "messages" {
			continue
		}
		list := d["items"].([]any)
		if len(list) > 100 {
			t.Fatalf("%d items in one delivery", len(list))
		}
		for _, it := range list {
			id := it.(map[string]any)["remoteId"].(string)
			items[id]++
			if d["historical"] == false {
				live = live || strings.Contains(id, "mid.live")
			} else if strings.HasPrefix(id, "300:") {
				t.Fatal("a group's history left the connector")
			}
		}
	}
	if len(items) != 301 || !live {
		t.Fatalf("%d messages, live %v", len(items), live)
	}
	for id, n := range items {
		if n != 1 {
			t.Fatalf("%s delivered %d times", id, n)
		}
	}
	d, ok := w.crm.find(func(d map[string]any) bool { m, _ := d["import"].(map[string]any); return m["chatsDone"] == float64(1) })
	if !ok || d["import"].(map[string]any)["chatsTotal"] != float64(1) {
		t.Fatalf("progress %v", d)
	}
	var last time.Time
	for _, c := range w.fake.Calls() {
		if c.Method != fake.CallFetchPage {
			continue
		}
		// 28: the two clocks are read a moment apart.
		if gap := c.Wall.Sub(last); !last.IsZero() && gap < 28*time.Millisecond {
			t.Fatalf("two pages %s apart", gap)
		}
		last = c.Wall
	}
}

// Criterion 14: skipping the PIN reads no history; a stop mid-import goes on where it was.
func TestSkipAndResumeOfTheImport(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.PINStep = true // the kept PIN code (T194)
	w.fake.Secure().SetBackup(true)
	w.fake.ScriptLogin(fake.PasswordStep(), fake.Done("100000000000001", "Ana"))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
	if ans := w.post(t, map[string]string{"step": "skip_pin"}); ans["state"] != "ready" {
		t.Fatalf("%v", ans)
	}
	time.Sleep(50 * time.Millisecond)
	if w.fake.CallCount("FetchPage")+w.fake.CallCount("Threads") != 0 {
		t.Fatal("history was read without the PIN")
	}
	v := newWorld(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	v.fake.Secure().AddThread(direct, provider.HistoryPage{Messages: []provider.Message{v.fake.MessageIn(direct, "old", fake.Text("h"))}})
	v.vault.rows = map[string][]byte{"s:account": []byte(`{"id":"100000000000001","name":"Ana"}`), "s:token": []byte(token), "s:accepted": []byte("1"), "s:import": []byte(`{"started":true,"before":{"200000000000001":"cursor-7"},"total":1}`)}
	v.svc.Restore(context.Background(), []string{session})
	waitFor(t, "the resumed page", func() bool { _, ok := v.crm.find(kind("messages")); return ok })
}

// Case 60 at the connector: a temporary id, and the update that arrives before the reply is recorded.
func TestATemporaryIDIsReplacedEvenWhenTheUpdateIsEarly(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	client := "11111111-1111-4111-8111-111111111111"
	w.fake.PushSent("200000000000001", "77", "mid.final")
	w.fake.ScriptSend(fake.SendReply{Result: provider.SendResult{ThreadID: "200000000000001", MessageID: "77"}})
	_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/messages", map[string]string{"clientId": client, "peerId": "200000000000001", "body": "Hi"})
	if ans["state"] != "accepted" || ans["pendingId"] != "200000000000001:77" {
		t.Fatalf("%v", ans)
	}
	waitFor(t, "sent", func() bool {
		d, ok := w.crm.find(kind("sent"))
		return ok && d["clientId"] == client && d["finalId"] == "200000000000001:mid.final"
	})
}

// Criterion 19: refused is failed, no answer is unknown, and neither is tried again.
func TestAFailedOrUnansweredSendIsNeverRetried(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.SendTimeout = 60 * time.Millisecond
	w.signIn(t)
	w.fake.ScriptSend(fake.SendReply{Err: provider.ErrRejected}, fake.SendReply{Hang: true}, fake.SendReply{Err: errors.New("connection reset")})
	for _, want := range []string{"failed", "unknown", "unknown"} {
		_, ans := w.call(t, http.MethodPost, "/sessions/"+session+"/messages", map[string]string{"clientId": "11111111-1111-4111-8111-111111111111", "peerId": "200000000000001", "body": "Hi"})
		if ans["state"] != want {
			t.Fatalf("want %s, got %v", want, ans)
		}
	}
	if n := w.fake.CallCount("Send"); n != 3 {
		t.Fatalf("%d sends", n)
	}
}

// Item 4 of the review of f51ae377, criterion 22: Meta not confirming is remoteStopped false, which is MS69.
func TestAnUnconfirmedSignOutIsNeverReportedAsConfirmed(t *testing.T) {
	for _, c := range []struct {
		confirmed bool
		err       error
		want      bool
	}{{false, nil, false}, {true, errors.New("no answer"), false}, {true, nil, true}} {
		w := newWorld(t)
		w.signIn(t)
		w.fake.SetLogout(c.confirmed, c.err)
		if _, ans := w.call(t, http.MethodDelete, "/sessions/"+session, nil); ans["remoteStopped"] != c.want {
			t.Fatalf("%+v: %v", c, ans)
		}
	}
	w := newWorld(t)
	if _, ans := w.call(t, http.MethodDelete, "/sessions/"+session, nil); ans["remoteStopped"] != false {
		t.Fatalf("an unknown session: %v", ans)
	}
}

// A message that could not be read and then arrives readable replaces its line.
func TestAReadableResendReplacesTheUnreadableLine(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	m := w.fake.MessageIn(direct, "mid.x", fake.Text(""))
	m.Undecryptable = true
	w.fake.PushMessage(m)
	w.fake.PushMessage(w.fake.MessageIn(direct, "mid.x", fake.Text("Readable now")))
	waitFor(t, "both", func() bool {
		b, _ := json.Marshal(w.crm.deliveries())
		return strings.Contains(string(b), "Readable now")
	})
	order := []string{}
	for _, d := range w.crm.deliveries() {
		if d["type"] == "messages" || d["type"] == "deleted" {
			order = append(order, d["type"].(string))
		}
	}
	// T120 step 6: the readable message replaces the line in place; a "deleted" would leave the hash that refuses it.
	if strings.Join(order, ",") != "messages,messages" {
		t.Fatalf("%v", order)
	}
}

// Criterion 16: a voice message the backend cannot take now is retried, never turned into a line.
func TestAVoiceMessageWaitsForTheBackend(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.AddMedia("v1", fake.VoiceBytes(2000), "audio/mp4")
	waitFor(t, "ready", func() bool { _, ok := w.crm.find(kind("state")); return ok })
	w.fake.PushThread(direct)
	w.crm.set(http.StatusServiceUnavailable)
	msg := w.fake.MessageIn(direct, "mid.v", fake.Voice("v1", 2000, "audio/mp4"))
	done := make(chan bool, 1)
	w.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
	if <-done {
		t.Fatal("acknowledged although its recording was not stored")
	}
	w.crm.set(0)
	w.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
	if !<-done {
		t.Fatal("refused")
	}
	waitFor(t, "the item", func() bool {
		b, _ := json.Marshal(w.crm.deliveries())
		return strings.Contains(string(b), `"sha256"`)
	})
}

// A pending sign-in that waited too long leaves nothing running.
func TestAnExpiredSignInIsAbandoned(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.TickEvery = 5 * time.Millisecond
	var mu sync.Mutex
	now := time.Now()
	w.svc.cfg.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	w.fake.ScriptLogin(fake.PasswordStep(), fake.ApprovalStep(false), fake.Awaiting(fake.Done("1", "A")))
	w.call(t, http.MethodPut, "/sessions/"+session, map[string]string{"deliveryToken": token})
	w.post(t, map[string]string{"step": "password", "username": "a@example.test", "password": "p"})
	mu.Lock()
	now = now.Add(11 * time.Minute)
	mu.Unlock()
	waitFor(t, "expired", func() bool { a := w.get(t); return a["state"] == "closed" && a["error"] == "expired" })
	waitFor(t, "the cancel", func() bool { return w.fake.CallCount("CancelLogin") == 1 })
}

// SIGTERM disconnects and keeps the sign-in.
func TestShutdownKeepsTheSignIn(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.svc.Shutdown()
	if w.fake.CallCount("Close") == 0 || w.fake.CallCount("Logout") != 0 || !strings.Contains(w.vault.dump(), "s:account") {
		t.Fatal("a shutdown must disconnect without signing out")
	}
}
