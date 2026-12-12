package meta

import (
	"context"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 5: an unencrypted chat with no cursor is read from the live start. What Meta has between it and the
// first message it pushed is a gap row, as for any chat; that is how an accepted unencrypted request is read back.
func TestAnAcceptedRequestIsReadBackToTheLiveStart(t *testing.T) {
	p, v := testProvider(t)
	p.LiveStart(time.UnixMilli(5000))
	got := collect(t, p, true)
	go p.intakeLoop(p.alive())
	// While it was a request nothing of it was taken.
	req := inbox(table.ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0)
	req.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.6", SenderId: 200000000000001, TimestampMs: 6000, Text: "six"}}
	p.handleMeta(context.Background(), req)
	// Accepted: the chat is in the inbox, with no cursor, and Meta's page does not reach the live start.
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 8000, MinMessageId: "mid.8", HasMoreBefore: true}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.8", SenderId: 200000000000001, TimestampMs: 8000, Text: "eight"}}
	p.handleMeta(context.Background(), tbl)
	time.Sleep(50 * time.Millisecond)
	if row := v.rows[gapPrefix+peer]; row == nil || count(v, `"until":5000`) == 0 {
		t.Fatalf("no gap back to the live start: %s", row)
	}
	live := false
	for i := 0; i < 100 && !live; i++ {
		for _, e := range got() {
			live = live || e.Kind == provider.EventMessage && e.Message.ID == "mid.8"
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !live {
		t.Fatal("a message after the live start in a chat with no cursor is not passed on as missed")
	}
}

// A chat with no cursor whose page reaches back past the live start, or has nothing before, has no gap; without a
// live start (a first sign-in before its "ready" is answered) nothing changes: what comes is history.
func TestNoGapWhenThePageReachesTheLiveStart(t *testing.T) {
	for _, c := range []struct {
		name string
		live int64
		min  int64
		more bool
	}{{"reaches it", 5000, 4000, true}, {"nothing before", 5000, 8000, false}, {"no live start", 0, 8000, true}} {
		t.Run(c.name, func(t *testing.T) {
			p, v := testProvider(t)
			if c.live != 0 {
				p.LiveStart(time.UnixMilli(c.live))
			}
			collect(t, p, true)
			tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
			tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: c.min, MinMessageId: "mid.min", HasMoreBefore: c.more}}
			tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.min", SenderId: 200000000000001, TimestampMs: c.min, Text: "m"}}
			p.handleMeta(context.Background(), tbl)
			time.Sleep(50 * time.Millisecond)
			if v.rows[gapPrefix+peer] != nil {
				t.Fatal("a gap that is not there")
			}
		})
	}
}
