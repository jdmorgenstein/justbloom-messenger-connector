package service

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
)

// T120 step 5, "a cursor for each thread": a person's unencrypted and encrypted threads have a cursor each, and a
// cursor never moves past a message of its thread that is not delivered from the vault.
func TestEachThreadHasItsOwnCursor(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return strings.Contains(w.vault.dump(), "s:accepted") })
	plain := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	secret := fake.DirectThread("300000000000001", "200000000000001", "Carla")
	w.fake.PushThread(plain)
	w.fake.PushThread(secret)
	w.fake.PushMessage(w.fake.MessageIn(plain, "mid.1", fake.Text("One")))
	w.fake.PushMessage(w.fake.MessageIn(secret, "mid.2", fake.Text("Two")))
	waitFor(t, "both cursors", func() bool {
		d := w.vault.dump()
		return strings.Contains(d, "c:200000000000001=") && strings.Contains(d, "c:300000000000001=")
	})
	// The provider learns each cursor that moved (a gap row closes only when its answer brings nothing newer).
	waitFor(t, "the provider's cursors", func() bool {
		c := w.fake.Cursors()
		return !c["200000000000001"].IsZero() && !c["300000000000001"].IsZero()
	})
	row := regexp.MustCompile(`c:300000000000001=[^\s,;]*`)
	before := row.FindString(w.vault.dump())
	w.crm.set(http.StatusServiceUnavailable)
	w.fake.PushMessage(w.fake.MessageIn(secret, "mid.3", fake.Text("Three")))
	waitFor(t, "the queued item", func() bool { return strings.Contains(w.vault.dump(), "mid.3") })
	if got := row.FindString(w.vault.dump()); got != before {
		t.Fatalf("the cursor moved to %q past a message not delivered (was %q)", got, before)
	}
	if !strings.Contains(w.vault.dump(), "c:200000000000001=") {
		t.Fatal("the other thread's cursor went")
	}
}
