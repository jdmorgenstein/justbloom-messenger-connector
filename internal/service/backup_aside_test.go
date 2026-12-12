package service

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// What the provider sets aside itself obeys the same bound: the session's vault says when there is no room, and the operator hears of it.
func TestTheProviderSetsAsideOnlyWithinTheBound(t *testing.T) {
	c2Tune = func(cfg *Config) { cfg.AsideRows = 1 }
	defer func() { c2Tune = func(*Config) {} }()
	for _, full := range []bool{false, true} {
		rows := signedInRows()
		if full {
			rows[asidePrefix+"lightspeed:1:mid.x"], _ = json.Marshal(asideRow{Reason: "malformed", Kind: "lightspeed"})
		}
		be := &backend{}
		c := c2World(t, rows, be)
		var sess *Session
		waitFor(t, "the session", func() bool {
			c.svc.mu.Lock()
			defer c.svc.mu.Unlock()
			sess = c.svc.sessions[session]
			return sess != nil
		})
		r, ok := sess.vault.(interface{ Room(int) bool })
		if !ok || r.Room(10) == full {
			t.Fatalf("full %v: room %v", full, ok && r.Room(10))
		}
		if full {
			waitFor(t, "the operator told", func() bool { return be.counted("full", true) })
		}
		c.svc.Shutdown()
	}
}

// An unreadable message of a history page is stored as a line, and the line gives way when it is read later.
func TestAnUnreadableHistoryLineIsReplacedWhenReadAgain(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	w.fake.PushThread(direct)
	waitFor(t, "ready", func() bool { _, ok := w.crm.find(kind("state")); return ok })
	m := w.fake.MessageIn(direct, "108", fake.Text(""))
	m.Undecryptable, m.SentAt = true, time.Now().Add(-time.Hour)
	done := make(chan bool, 1)
	w.fake.Push(provider.Event{Kind: provider.EventHistoryPage, Page: &provider.HistoryPage{ThreadID: direct.ID, Messages: []provider.Message{m}}, Ack: func(ok bool) { done <- ok }})
	if !<-done {
		t.Fatal("the page was not taken")
	}
	w.fake.PushMessage(w.fake.MessageIn(direct, "108", fake.Text("Readable now")))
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
