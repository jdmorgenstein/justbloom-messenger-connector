package service

import (
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
)

// T120 step 5 (edge cases 6.3): the heartbeat tells archiveUnread, once a change until it landed, and its answer
// carries the live start, kept and told as the answer to "ready" is.
func TestTheHeartbeatTellsArchiveUnreadAndLearnsTheLiveStart(t *testing.T) {
	be := &backend{reply: `{"ok":true,"liveStart":1765400000000,"historyStart":1733864000000}`}
	c := c2World(t, signedInRows(), be, func(f *fake.Fake) { f.SetArchiveUnread(true) })
	for i := 0; i < 400 && c.vault.live() != "1765400000000"; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if got := c.vault.live(); got != "1765400000000" {
		t.Fatalf("s:live = %q after a heartbeat", got)
	}
	if !told(c, "1765400000000") {
		t.Fatal("the provider was not told the live start")
	}
	for i := 0; i < 400 && be.took(`"archiveUnread":true`) == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // about ten heartbeats
	if n := be.took(`"archiveUnread"`); n != 1 {
		t.Fatalf("archiveUnread told %d times", n)
	}
	c.fake.SetArchiveUnread(false)
	for i := 0; i < 400 && be.took(`"archiveUnread":false`) == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if be.took(`"archiveUnread":false`) != 1 {
		t.Fatal("the change was not told")
	}
}
