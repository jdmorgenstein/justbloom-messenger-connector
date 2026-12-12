package meta

import (
	"context"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 criterion 36, "What the new session reads" [O7]: a renewal's session is told its own start as the live start
// (the backend's "ready" answer names lease.created), so it reads nothing from before it. The account's live start, 90
// days earlier, stays with the backend. Two chats had activity in the signed-out stretch and none since the renewal;
// one has activity since. Meta's inbox load pushes one message of the signed-out stretch and not another.
func TestARenewalReadsOnlyFromItsOwnStart(t *testing.T) {
	old := rangeWait
	rangeWait = time.Millisecond
	defer func() { rangeWait = old }()
	const day = int64(24 * time.Hour / time.Millisecond)
	const renewal = int64(1765400000000)
	const quietA, quietB, busy = int64(200000000000001), int64(200000000000002), int64(200000000000003)
	p, v := testProvider(t)
	got := collect(t, p, true)
	p.LiveStart(time.UnixMilli(renewal))
	thread := func(key, activity int64) *table.LSDeleteThenInsertThread {
		return &table.LSDeleteThenInsertThread{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: "inbox", ParentThreadKey: -1, LastActivityTimestampMs: activity}
	}
	load := &table.LSTable{
		LSDeleteThenInsertContact: []*table.LSDeleteThenInsertContact{{Id: quietA, Name: "A", Gender: table.FEMALE_SINGULAR}, {Id: quietB, Name: "B", Gender: table.MALE_SINGULAR}, {Id: busy, Name: "C", Gender: table.FEMALE_SINGULAR}},
		LSDeleteThenInsertThread:  []*table.LSDeleteThenInsertThread{thread(quietA, renewal-10*day), thread(quietB, renewal-day), thread(busy, renewal+60000)},
		// The signed-out stretch's message that Meta pushes (mid.unpushed, in chat A two days before, it does not).
		LSInsertNewMessageRange: []*table.LSInsertNewMessageRange{
			{ThreadKey: quietB, MinTimestampMs: renewal - day, MinMessageId: "mid.pushed", HasMoreBefore: true},
			{ThreadKey: busy, MinTimestampMs: renewal + 60000, MinMessageId: "mid.after", HasMoreBefore: true},
		},
		LSUpsertMessage: []*table.LSUpsertMessage{
			{ThreadKey: quietB, MessageId: "mid.pushed", SenderId: quietB, TimestampMs: renewal - day, Text: "in the signed-out stretch"},
			{ThreadKey: busy, MessageId: "mid.after", SenderId: busy, TimestampMs: renewal + 60000, Text: "after the renewal"},
		},
		LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, ParentThreadKey: -1, MinLastActivityTimestampMS: renewal - 10*day, MinThreadKey: quietA, HasMoreBefore: true}},
	}
	go p.intakeLoop(p.alive())
	p.handleMeta(p.alive(), load)
	p.activityGaps(p.alive(), load)
	tasks := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return &table.LSTable{}, nil }}
	p.tasks = tasks
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	p.readingLoop(ctx, time.UnixMilli(renewal))
	time.Sleep(50 * time.Millisecond)

	tasks.mu.Lock()
	for _, task := range tasks.got {
		switch x := task.(type) {
		case *socket.FetchThreadsTask:
			t.Errorf("a reading-on page was asked for: the inbox load reaches the renewal's start: %+v", x)
		case *socket.FetchMessagesTask:
			if x.ReferenceTimestampMs <= renewal {
				t.Errorf("a chat's messages from before the renewal were fetched: %+v", x)
			}
		}
	}
	tasks.mu.Unlock()
	for _, key := range []int64{quietA, quietB} {
		if v.rows[gapPrefix+idOf(key)] != nil {
			t.Errorf("a gap row for %d, quiet since the renewal: %s", key, v.rows[gapPrefix+idOf(key)])
		}
	}
	p.mu.Lock()
	for id, g := range p.gaps {
		if g.Until < renewal {
			t.Errorf("chat %s is read back to %d, before the renewal", id, g.Until)
		}
	}
	p.mu.Unlock()
	history, live, unpushed := 0, 0, 0
	for _, e := range got() {
		switch {
		case e.Kind == provider.EventHistoryPage:
			for _, m := range e.Page.Messages {
				history += map[bool]int{true: 1}[m.ID == "mid.pushed"]
				unpushed += map[bool]int{true: 1}[m.ID == "mid.unpushed"]
			}
		case e.Kind == provider.EventMessage:
			live += map[bool]int{true: 1}[e.Message.ID == "mid.pushed"]
			unpushed += map[bool]int{true: 1}[e.Message.ID == "mid.unpushed"]
		}
	}
	if history != 1 || live != 0 || unpushed != 0 {
		t.Fatalf("the pushed message is passed on %d times as history and %d as live; the other %d times", history, live, unpushed)
	}
}
