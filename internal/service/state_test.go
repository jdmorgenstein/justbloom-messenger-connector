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

// T120 step 3, connector state.

func (v *memVault) row(name string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	val, ok := v.rows[name]
	return string(val), ok
}

// restart stops the service's session and brings it back from the same vault.
func (w *world) restart() *Session {
	w.svc.Shutdown()
	w.svc.drop(session)
	w.svc.Restore(context.Background(), []string{session})
	return w.svc.session(session)
}

// Edge cases 6.1 (s:challenges) and 7.2: a needs-a-person state and the checks
// not yet told survive a restart; the restored session does not connect.
func TestANeedsAPersonStateAndItsCheckAreKeptInTheVault(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.fake.PushStop(provider.StopCheckNeeded)
	waitFor(t, "the rows", func() bool {
		ended, _ := w.vault.row("s:ended")
		n, _ := w.vault.row("s:challenges")
		return ended == "check_needed" && n == "1"
	})
	n := w.connects()
	sess := w.restart()
	if sess == nil {
		t.Fatal("not restored")
	}
	time.Sleep(80 * time.Millisecond)
	if got := sess.status()["state"]; got != "check_needed" || w.connects() != n {
		t.Fatalf("state %v, %d connects after %d", got, w.connects(), n)
	}
	sess.heartbeat()
	if _, ok := w.crm.find(func(d map[string]any) bool { return d["type"] == "heartbeat" && d["challenges"] == float64(1) }); !ok {
		t.Fatal("the check was not told")
	}
	if v, ok := w.vault.row("s:challenges"); ok && v != "0" {
		t.Fatalf("s:challenges is %q after the heartbeat's 2xx", v)
	}
	sess.heartbeat()
	beats := 0
	for _, d := range w.crm.deliveries() {
		if d["type"] == "heartbeat" && d["challenges"] != nil {
			beats++
		}
	}
	if beats != 1 {
		t.Fatalf("told in %d heartbeats", beats)
	}
}

// A check that could not be committed with its state is still counted once the vault takes it.
func TestACheckIsKeptOnceTheVaultTakesIt(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	w.vault.arm(2)
	w.fake.PushStop(provider.StopCheckNeeded)
	waitFor(t, "the rows", func() bool {
		ended, _ := w.vault.row("s:ended")
		n, _ := w.vault.row("s:challenges")
		return ended == "check_needed" && n == "1"
	})
}

func (w *world) told(state string) int {
	n := 0
	for _, d := range w.crm.deliveries() {
		if d["type"] == "state" && d["state"] == state {
			n++
		}
	}
	return n
}

// Edge cases 7.2: a needs-a-person state does not wait behind an item that cannot be delivered.
func TestANeedsAPersonStateGoesPastTheQueue(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		if strings.Contains(body, `"messages"`) {
			return http.StatusServiceUnavailable, ""
		}
		return 0, ""
	}
	w.crm.mu.Unlock()
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	msg := w.fake.MessageIn(direct, "mid.stuck", fake.Text("Hello"))
	done := make(chan bool, 1)
	w.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
	if !<-done {
		t.Fatal("not taken")
	}
	w.fake.PushStop(provider.StopSignedOut)
	waitFor(t, "the state", func() bool { return w.told("signed_out") == 1 })
	if !strings.Contains(w.vault.dump(), "mid.stuck") {
		t.Fatal("the message left the queue")
	}
}

// ... and is posted until it lands, also after a restart; once it landed, a restart does not post it again.
func TestANeedsAPersonStateIsPostedUntilItLands(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	var refused atomic.Int32
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		if strings.Contains(body, `"signed_out"`) && refused.Add(1) <= 3 {
			return http.StatusBadGateway, ""
		}
		return 0, ""
	}
	w.crm.mu.Unlock()
	w.fake.PushStop(provider.StopSignedOut)
	waitFor(t, "the state", func() bool { return w.told("signed_out") == 1 })
	waitFor(t, "s:told", func() bool { v, _ := w.vault.row("s:told"); return v == "signed_out" })
	w.restart()
	time.Sleep(100 * time.Millisecond)
	if n := w.told("signed_out"); n != 1 {
		t.Fatalf("told %d times", n)
	}
	// A state that never landed before the restart is posted after it.
	_ = w.vault.Commit(context.Background(), nil, []string{"s:told"})
	w.restart()
	waitFor(t, "the state again", func() bool { return w.told("signed_out") == 2 })
}

// beats answers the heartbeats by the verdicts given, one each, then by ok.
func (w *world) beats(verdicts ...string) *atomic.Int32 {
	var asked atomic.Int32
	status := map[string]int{"unavailable": 503, "workspace_inactive": 409, "channel_off": 404, "authority_changed": 409, "unknown_session": 404, "not_active": 409, "": 502}
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		if !strings.Contains(body, `"heartbeat"`) {
			return 0, ""
		}
		n := int(asked.Add(1))
		if n > len(verdicts) || verdicts[n-1] == "ok" {
			return 0, ""
		}
		return status[verdicts[n-1]], verdicts[n-1]
	}
	w.crm.mu.Unlock()
	return &asked
}

// T120.md, restore: before a restored session connects it asks Just Bloom; it waits and asks again
// while there is no answer of Just Bloom's own, unavailable or workspace_inactive.
func TestARestoredSessionAsksBeforeItConnects(t *testing.T) {
	w := newWorld(t)
	w.svc.cfg.RetryMax = 40 * time.Millisecond
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	asked := w.beats("", "unavailable", "workspace_inactive", "ok")
	n := w.connects()
	w.restart()
	waitFor(t, "three questions", func() bool { return asked.Load() >= 3 })
	if w.connects() != n {
		t.Fatal("it connected before ok")
	}
	waitFor(t, "the connect", func() bool { return w.connects() == n+1 })
	if asked.Load() != 4 {
		t.Fatalf("asked %d times", asked.Load())
	}
}

// ... it connects after channel_off, and after any other verdict it does not.
func TestARestoredSessionConnectsOnlyAfterOkOrChannelOff(t *testing.T) {
	for verdict, connects := range map[string]bool{"channel_off": true, "authority_changed": false} {
		w := newWorld(t)
		w.signIn(t)
		waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
		asked := w.beats(verdict)
		n := w.connects()
		sess := w.restart()
		waitFor(t, "the question", func() bool { return asked.Load() >= 1 })
		time.Sleep(80 * time.Millisecond)
		if (w.connects() == n+1) != connects || (!connects && !sess.stopped()) {
			t.Fatalf("%s: %d connects after %d, stopped %v", verdict, w.connects(), n, sess.stopped())
		}
	}
}

// Edge cases 7.2: a stop verdict is acted on whichever post gets it first: a heartbeat ...
func TestAStopVerdictToAHeartbeatStopsTheSession(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	w.beats("authority_changed")
	sess := w.svc.session(session)
	sess.heartbeat()
	if !sess.stopped() {
		t.Fatal("still running")
	}
}

// ... or a recording's upload.
func TestAStopVerdictToAnUploadStopsTheSession(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.AddMedia("v1", fake.VoiceBytes(2000), "audio/mp4")
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	w.fake.PushThread(direct)
	w.crm.mu.Lock()
	w.crm.answer = func(path, _ string) (int, string) {
		if strings.Contains(path, "/media/") {
			return http.StatusNotFound, "channel_off"
		}
		return 0, ""
	}
	w.crm.mu.Unlock()
	msg := w.fake.MessageIn(direct, "mid.v", fake.Voice("v1", 2000, "audio/mp4"))
	done := make(chan bool, 1)
	w.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	sess := w.svc.session(session)
	if sess == nil || !sess.stopped() {
		t.Fatal("still running")
	}
}

// ... or a set-aside delivery offered again.
func TestAStopVerdictToARedeliveryStopsTheSession(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	row, _ := json.Marshal(asideRow{Reason: reasonRefused, Kind: kindDelivery, At: 1, Queued: &queued{Body: []byte(`{"type":"messages","historical":false,"items":[{"id":"mid.aside"}]}`)}})
	_ = w.vault.Commit(context.Background(), map[string][]byte{asidePrefix + "delivery:1": row}, nil)
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		if strings.Contains(body, "mid.aside") {
			return http.StatusConflict, "authority_changed"
		}
		return 0, ""
	}
	w.crm.mu.Unlock()
	sess := w.restart()
	sess.redeliver()
	if !sess.stopped() {
		t.Fatal("still running")
	}
}

// Criterion 33 [T10]: each limit of the held requests is counted in
// requestsDropped, told in the heartbeat and lowered only once one landed.
func TestRequestsDroppedIsToldInTheHeartbeatAndClearedOnceItLanded(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	sess := w.svc.session(session)
	waitFor(t, "the account taken", func() bool { sess.mu.Lock(); defer sess.mu.Unlock(); return sess.accepted && sess.account != nil })
	w.fake.DropRequests(3)
	w.crm.set(503)
	sess.heartbeat()
	if w.fake.RequestsDropped() != 3 {
		t.Fatalf("lowered to %d without a 2xx", w.fake.RequestsDropped())
	}
	w.crm.set(0)
	sess.heartbeat()
	if _, ok := w.crm.find(func(d map[string]any) bool {
		in, _ := d["intake"].(map[string]any)
		return d["type"] == "heartbeat" && in["requestsDropped"] == float64(3)
	}); !ok {
		t.Fatal("requestsDropped was not told")
	}
	if n := w.fake.RequestsDropped(); n != 0 {
		t.Fatalf("still %d after the heartbeat's 2xx", n)
	}
	sess.heartbeat()
	beats := 0
	for _, d := range w.crm.deliveries() {
		if in, _ := d["intake"].(map[string]any); d["type"] == "heartbeat" && in["requestsDropped"] != nil {
			beats++
		}
	}
	if beats != 1 {
		t.Fatalf("requestsDropped told %d times", beats)
	}
}
