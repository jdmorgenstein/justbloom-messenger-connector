package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// At the bound of what can be set aside nothing is dropped: the item stays at
// the head of the queue, what follows waits behind it, and the operator hears
// of it although the queue stands still.
func TestAtTheBoundNothingIsDropped(t *testing.T) {
	be := &backend{}
	be.set(refuse1("canary", 400, "invalid_delivery"))
	c2Tune = func(cfg *Config) { cfg.AsideRows, cfg.Redeliver = 1, 5*time.Millisecond }
	defer func() { c2Tune = func(*Config) {} }()
	c := c2World(t, signedInRows(), be)
	c.push("mid.1", "canary one")
	waitFor(t, "the first", func() bool { return be.counted("setAside", 1) })
	c.push("mid.2", "canary two")
	c.push("mid.3", "a good one behind it")
	waitFor(t, "the bound", func() bool { return be.counted("full", true) })
	time.Sleep(60 * time.Millisecond)
	for _, text := range []string{"canary one", "canary two", "a good one behind it"} {
		if strings.Count(c.vault.dump(), text) != 1 {
			t.Fatalf("%q is not in the vault once", text)
		}
	}
	if be.took("a good one") != 0 {
		t.Fatal("delivered past an item that is still the head of the queue")
	}
	be.set(nil)
	waitFor(t, "everything after the fix", func() bool { return be.took("canary two") == 1 && be.took("a good one") == 1 })
	waitFor(t, "the bound to clear", func() bool { return be.counted("full", false) })
}

// Past the bound of waiting deliveries an event is refused, not taken and lost: Meta keeps it.
func TestAFullQueueAcknowledgesNothing(t *testing.T) {
	be := &backend{}
	be.set(func(body string) (int, string) {
		if strings.Contains(body, `"heartbeat"`) {
			return 0, ""
		}
		return 503, "unavailable"
	})
	c2Tune = func(cfg *Config) { cfg.QueueBytes = 400 }
	defer func() { c2Tune = func(*Config) {} }()
	c := c2World(t, signedInRows(), be)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	c.fake.PushThread(direct)
	push := func(id string) bool {
		msg := c.fake.MessageIn(direct, id, fake.Text(strings.Repeat("x", 100)))
		done := make(chan bool, 1)
		c.fake.Push(provider.Event{Kind: provider.EventMessage, Message: &msg, Ack: func(ok bool) { done <- ok }})
		return <-done
	}
	if !push("mid.1") || push("mid.2") {
		t.Fatal("the bound is not where it was set")
	}
	waitFor(t, "the bound", func() bool { return be.counted("full", true) })
	be.set(nil)
	waitFor(t, "room again", func() bool { return push("mid.3") })
}

// What the library dropped before the connector saw it is counted once, across a restart.
func TestLostMessagesAreCountedOnce(t *testing.T) {
	be := &backend{}
	be.set(func(string) (int, string) { return 503, "unavailable" })
	c := c2World(t, signedInRows(), be)
	c.fake.Push(provider.Event{Kind: provider.EventLost})
	c.fake.Push(provider.Event{Kind: provider.EventLost})
	waitFor(t, "the row", func() bool { return strings.Contains(c.vault.dump(), "s:lost=2") })
	c.svc.Shutdown()
	// A heartbeat posted before the stop may still be on its way: it must meet the refusal, not the next world's
	// acceptance (accepted with no answer read, it would be counted again). Close waits for it.
	c.srv.Close()
	be.set(nil)
	next := c2World(t, c.vault.rows, be)
	total := func() (n float64) {
		for _, b := range be.beats() {
			if intake, _ := b["intake"].(map[string]any); intake != nil {
				v, _ := intake["lost"].(float64)
				n += v
			}
		}
		return
	}
	waitFor(t, "the count", func() bool { return total() == 2 && be.counted("lost", 0) })
	if !strings.Contains(next.vault.dump(), "s:lost=0") {
		t.Fatal("a restart would count them again")
	}
}

// What waits for its chat is counted too, with how long the oldest waits.
func TestWaitingIsCounted(t *testing.T) {
	be := &backend{}
	c := c2World(t, signedInRows(), be)
	since := time.Now().Add(-time.Hour)
	c.fake.SetWaiting(provider.Waiting{Count: 3, Since: since, Full: true})
	waitFor(t, "the count", func() bool { return be.counted("waiting", 3) && be.counted("full", true) })
	beats := be.beats()
	if got := beats[len(beats)-1]["intake"].(map[string]any)["waitingSince"].(float64); int64(got) != since.UnixMilli() {
		t.Fatalf("%v", got)
	}
}

// A session that is signed out says how much it never delivered: it goes with the vault, and is not silent.
func TestASignOutSaysWhatWasNotDelivered(t *testing.T) {
	be := &backend{}
	be.set(refuse1("canary", 400, "invalid_delivery"))
	c := c2World(t, signedInRows(), be)
	c.fake.SetWaiting(provider.Waiting{Count: 2, Since: time.Now()})
	c.push("mid.1", "canary one")
	waitFor(t, "set aside", func() bool { return be.counted("setAside", 1) })
	be.set(func(string) (int, string) { return 503, "unavailable" })
	c.push("mid.2", "queued")
	waitFor(t, "queued", func() bool { return strings.Contains(c.vault.dump(), "queued") })
	waitFor(t, "the queue", func() bool {
		sess := c.svc.session(session)
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return len(sess.queue) == 1
	})
	if ok, n := c.svc.session(session).signOut(context.Background()); !ok || n != 4 {
		t.Fatalf("%v, %d not delivered", ok, n)
	}
}

// The operator hears of a set-aside soon, not at the next regular heartbeat.
func TestACountIsToldSoon(t *testing.T) {
	c2Tune = func(cfg *Config) { cfg.Heartbeat, cfg.HeartbeatSoon = time.Hour, time.Millisecond }
	defer func() { c2Tune = func(*Config) {} }()
	be := &backend{}
	be.set(refuse1("canary", 400, "invalid_delivery"))
	c := c2World(t, signedInRows(), be)
	c.push("mid.1", "canary one")
	waitFor(t, "the count", func() bool { return be.counted("setAside", 1) })
}
