package meta

import (
	"context"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"
)

// T120 step 5 ("Reading the inbox on"): an unencrypted chat on a reading-on page whose activity is newer than its
// cursor (without one, the live start), and whose messages did not come with the page, gets a gap row.

func activityPage(activity int64) *table.LSTable {
	return &table.LSTable{LSDeleteThenInsertThread: []*table.LSDeleteThenInsertThread{{ThreadKey: peerKey, ThreadType: table.ONE_TO_ONE, FolderName: "inbox", LastActivityTimestampMs: activity}}}
}

func TestAChatWhoseActivityIsNewerThanItsCursorGetsAGapRow(t *testing.T) {
	p, v := testProvider(t)
	lightspeedThread(p, false)
	p.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	if !p.activityGaps(context.Background(), activityPage(4000)) || gapOpen(p) {
		t.Fatal("a chat with nothing after its cursor got a gap")
	}
	if !p.activityGaps(context.Background(), activityPage(8000)) || !gapOpen(p) || count(v, "until") == 0 {
		t.Fatal("no gap row for activity after the cursor")
	}
	p.mu.Lock()
	g := *p.gaps[peer]
	p.mu.Unlock()
	if g.Until != 5000 || g.Key != peerKey || g.RefTime != 8001 {
		t.Fatalf("%+v", g)
	}
	// Its messages came with the page: the range decides, as upsert does.
	q, _ := testProvider(t)
	lightspeedThread(q, false)
	q.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	withMessages := activityPage(8000)
	withMessages.LSInsertNewMessageRange = gapAnswer(4000, "mid.4", true, 8000).LSInsertNewMessageRange
	if !q.activityGaps(context.Background(), withMessages) || gapOpen(q) {
		t.Fatal("a gap row for a chat whose messages came with the page")
	}
}

func TestWithNoCursorTheGapGoesBackToTheLiveStartAndEncryptedChatsGetNone(t *testing.T) {
	p, _ := testProvider(t)
	lightspeedThread(p, false)
	if !p.activityGaps(context.Background(), activityPage(8000)) || gapOpen(p) {
		t.Fatal("a gap before the live start is told")
	}
	p.LiveStart(time.UnixMilli(3000))
	if !p.activityGaps(context.Background(), activityPage(8000)) || !gapOpen(p) || p.gaps[peer].Until != 3000 {
		t.Fatal("no gap back to the live start")
	}
	q, _ := testProvider(t)
	lightspeedThread(q, true)
	q.LiveStart(time.UnixMilli(3000))
	if !q.activityGaps(context.Background(), activityPage(8000)) || gapOpen(q) {
		t.Fatal("an encrypted chat got a gap row: its messages come over its own connection")
	}
}
