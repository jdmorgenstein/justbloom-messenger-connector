package service

import (
	"strings"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 row 6, "Never back": an unsend takes the message out of every copy the connector still holds,
// queued (held behind a failing route) and set aside (refused by the route), in the commit of the unsend.
func TestAnUnsendRemovesTheQueuedAndSetAsideCopies(t *testing.T) {
	for _, where := range []string{"queued", "set aside"} {
		be := &backend{}
		rows := signedInRows()
		// Items of the adapter's, set aside: the one of the same message goes too, another message's stays.
		rows[asidePrefix+"lightspeed:200000000000001:mid.1"] = []byte(`{"kind":"lightspeed"}`)
		rows[asidePrefix+"lightspeed:200000000000001:mid.9"] = []byte(`{"kind":"lightspeed"}`)
		c := c2World(t, rows, be)
		if where == "queued" {
			be.set(refuse1("unsent soon", 503, ""))
		} else {
			be.set(refuse1("unsent soon", 400, "invalid_delivery"))
		}
		direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
		c.fake.PushThread(direct)
		c.fake.PushMessage(c.fake.MessageIn(direct, "mid.1", fake.Text("unsent soon")))
		prefix := "q:"
		if where == "set aside" {
			prefix = asidePrefix
		}
		waitFor(t, where, func() bool {
			for _, line := range strings.Split(c.vault.dump(), "\n") {
				if strings.HasPrefix(line, prefix) && strings.Contains(line, "unsent soon") {
					return true
				}
			}
			return false
		})
		c.fake.PushUnsend(provider.Unsend{ThreadID: direct.ID, MessageIDs: []string{"mid.1"}})
		waitFor(t, where+": the unsend", func() bool { return strings.Contains(c.vault.dump(), `"deleted"`) || be.took(`"deleted"`) > 0 })
		dump := c.vault.dump()
		if strings.Contains(dump, "unsent soon") || strings.Contains(dump, ":mid.1=") || !strings.Contains(dump, ":mid.9=") {
			t.Fatalf("%s: a copy of the unsent message is still held, or another went:\n%s", where, dump)
		}
		be.set(nil)
		waitFor(t, where+": the unsend delivered", func() bool { return be.took(`"deleted"`) > 0 })
		c.svc.Shutdown()
		next := c2World(t, c.vault.rows, be)
		waitFor(t, where+": the queue empty", func() bool { return !strings.Contains("\n"+next.vault.dump(), "\nq:") })
		if be.took("unsent soon") != 0 {
			t.Fatalf("%s: the unsent message was delivered", where)
		}
		next.svc.Shutdown()
	}
}

// An unsend the backup shows (page.Unsent) is delivered as an unsend, and takes the queued copy too.
func TestAnUnsendFromTheBackupIsDeliveredAndTakesTheQueuedCopy(t *testing.T) {
	be := &backend{}
	c := c2World(t, signedInRows(), be)
	be.set(refuse1("unsent soon", 503, ""))
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	c.fake.PushThread(direct)
	c.fake.PushMessage(c.fake.MessageIn(direct, "mid.1", fake.Text("unsent soon")))
	waitFor(t, "queued", func() bool { return strings.Contains(c.vault.dump(), "unsent soon") })
	done := make(chan bool, 1)
	c.fake.Push(provider.Event{Kind: provider.EventHistoryPage, Page: &provider.HistoryPage{ThreadID: direct.ID, Unsent: []string{"mid.1"}}, Ack: func(ok bool) { done <- ok }})
	if !<-done {
		t.Fatal("the page was not taken")
	}
	waitFor(t, "the unsend delivered", func() bool { return be.took(`"deleted"`) == 1 && be.took(`"mid.1"`) == 1 })
	if strings.Contains(c.vault.dump(), "unsent soon") || be.took("unsent soon") != 0 {
		t.Fatalf("the unsent message is still held or was delivered:\n%s", c.vault.dump())
	}
}
