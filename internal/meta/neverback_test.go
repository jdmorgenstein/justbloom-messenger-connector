package meta

import (
	"context"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 6 ("Never back"): an unsend learned from Meta's inbox at a reconnect (IsUnsent in what Meta pushes at
// connect) is passed on as an unsend, so the backend keeps its hash; it is not just skipped.
func TestAnUnsendLearnedAtAReconnectIsPassedOn(t *testing.T) {
	p, _ := testProvider(t)
	p.LiveStart(time.UnixMilli(5000))
	got := collect(t, p, true)
	go p.intakeLoop(p.alive())
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 6000, MinMessageId: "mid.6", HasMoreBefore: false}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.6", SenderId: 200000000000001, TimestampMs: 6000, Text: "six"}, {ThreadKey: 200000000000001, MessageId: "mid.7", SenderId: 200000000000001, TimestampMs: 7000, IsUnsent: true}}
	p.handleMeta(context.Background(), tbl)
	for i := 0; i < 200; i++ {
		for _, e := range got() {
			if e.Kind == provider.EventUnsend && e.Unsend.MessageIDs[0] == "mid.7" {
				return
			}
			if e.Kind == provider.EventMessage && e.Message.ID == "mid.7" {
				t.Fatal("an unsent message was passed on as a message")
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the unsend learned at a reconnect was not passed on")
}
