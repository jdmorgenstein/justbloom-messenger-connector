package meta

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 5: when a gap row closes ("Reading the inbox on"), and group 95 read on while a message waits.

const peerKey = 200000000000001

// withGap is a provider whose chat with peer has its cursor at 5000 and a gap from 8000 back to it.
func withGap(t *testing.T) (*Provider, *memVault) {
	p, v := testProvider(t)
	lightspeedThread(p, false)
	p.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	g := &gap{Until: 5000, Key: peerKey, RefTime: 8000, RefID: "mid.8", At: 1}
	if !p.keepGaps(context.Background(), map[string]*gap{peer: g}, true) {
		t.Fatal("the gap was not kept")
	}
	return p, v
}

func gapAnswer(minMs int64, minID string, more bool, msgs ...int64) *table.LSTable {
	tbl := &table.LSTable{LSInsertNewMessageRange: []*table.LSInsertNewMessageRange{{ThreadKey: peerKey, MinTimestampMs: minMs, MinMessageId: minID, HasMoreBefore: more}}}
	for _, ms := range msgs {
		tbl.LSUpsertMessage = append(tbl.LSUpsertMessage, &table.LSUpsertMessage{ThreadKey: peerKey, MessageId: "mid." + time.UnixMilli(ms).Format("150405.000"), SenderId: peerKey, TimestampMs: ms, Text: "x"})
	}
	return tbl
}

func gapOpen(p *Provider) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gaps[peer] != nil
}

func TestAGapClosesWhenItsFetchReachesTheCursorAndBringsNothingNewer(t *testing.T) {
	p, v := withGap(t)
	// The activity was a reaction: back to the cursor, and no message after it.
	if !p.take(context.Background(), gapAnswer(4000, "mid.4", true, 4000)) {
		t.Fatal("not taken")
	}
	if gapOpen(p) || count(v, "until") > 0 {
		t.Fatal("a gap whose fetch reached the cursor and brought nothing newer stays open")
	}
}

func TestAnAnswerWithAFailedTaskClosesNothing(t *testing.T) {
	p, v := withGap(t)
	tbl := gapAnswer(4000, "mid.4", false)
	tbl.LSHandleFailedTask = []*table.LSHandleFailedTask{{}}
	if !p.take(context.Background(), tbl) {
		t.Fatal("not taken")
	}
	if !gapOpen(p) || count(v, "until") == 0 {
		t.Fatal("an answer with a failed task closed the gap")
	}
}

func TestAGapStaysWhileItsAnswerBringsAMessageNewerThanTheCursor(t *testing.T) {
	p, _ := withGap(t)
	answer := gapAnswer(4000, "mid.4", true, 6000, 4000)
	if !p.take(context.Background(), answer) {
		t.Fatal("not taken")
	}
	if !gapOpen(p) {
		t.Fatal("the gap closed while a message newer than the cursor was not yet delivered")
	}
	// The session delivered it and moved the cursor: the same answer now brings nothing newer.
	p.Resume(map[string]time.Time{peer: time.UnixMilli(6000)})
	if !p.take(context.Background(), answer) {
		t.Fatal("not taken")
	}
	if gapOpen(p) {
		t.Fatal("the gap stays after everything its answer brought was delivered")
	}
}

func TestAGapWhoseAnswerHasARangeAfterTheCursorAndNoMessageStays(t *testing.T) {
	p, _ := withGap(t)
	if !p.take(context.Background(), gapAnswer(7000, "", true)) {
		t.Fatal("not taken")
	}
	p.mu.Lock()
	g := p.gaps[peer]
	p.mu.Unlock()
	if g == nil || g.RefID != "mid.8" || g.Until != 5000 {
		t.Fatalf("%+v", g)
	}
}

// moreThreadsFake answers group 95's pages in turn and counts them.
type moreThreadsFake struct {
	mu    sync.Mutex
	pages []func() (*socket.KeyStoreData, *table.LSTable)
	asked int
}

func (f *moreThreadsFake) fetch(_ context.Context, group int64) (*socket.KeyStoreData, *table.LSTable, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if group != 95 {
		panic("not group 95")
	}
	f.asked++
	if f.asked > len(f.pages) {
		return nil, nil, nil
	}
	s, tbl := f.pages[f.asked-1]()
	return s, tbl, nil
}

func (f *moreThreadsFake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

func otherThread(key int64) *table.LSTable {
	return &table.LSTable{LSDeleteThenInsertThread: []*table.LSDeleteThenInsertThread{{ThreadKey: key, ThreadType: table.ENCRYPTED_OVER_WA_ONE_TO_ONE, FolderName: "inbox"}}}
}

func waitInIntake(t *testing.T, p *Provider, at time.Time) {
	t.Helper()
	ev := provider.Event{Kind: provider.EventMessage, Message: &provider.Message{ID: "wa.1", ThreadID: peer, SentAt: at, Content: provider.Content{Kind: provider.ContentText, Text: "hello"}}}
	if !p.keepEvents(context.Background(), []threadEvent{{peer, ev, 700}}) {
		t.Fatal("not kept")
	}
}

func TestGroup95IsReadOnWhileAMessageWaitsForAnEncryptedChatThatIsNotKnown(t *testing.T) {
	fastReading(t)
	p, _ := testProvider(t)
	got := collect(t, p, true)
	at := time.Now().Add(-time.Hour)
	f := &moreThreadsFake{pages: []func() (*socket.KeyStoreData, *table.LSTable){
		func() (*socket.KeyStoreData, *table.LSTable) {
			return &socket.KeyStoreData{MinLastActivityTimestampMs: time.Now().UnixMilli(), MinThreadKey: 9, HasMoreBefore: true}, otherThread(300000000000009)
		},
		func() (*socket.KeyStoreData, *table.LSTable) {
			return &socket.KeyStoreData{MinLastActivityTimestampMs: at.Add(time.Minute).UnixMilli(), MinThreadKey: 8, HasMoreBefore: true}, inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "inbox", table.UNKNOWN_SINGULAR, 0)
		},
	}}
	p.moreThreads = f.fetch
	go p.intakeLoop(p.alive())
	go p.encryptedReadOn(p.alive())
	time.Sleep(20 * time.Millisecond)
	if f.count() != 0 {
		t.Fatal("group 95 was read on with nothing waiting")
	}
	waitInIntake(t, p, at)
	delivered := func() bool {
		for _, e := range got() {
			if e.Kind == provider.EventMessage && e.Message.ID == "wa.1" {
				return true
			}
		}
		return false
	}
	for i := 0; i < 400 && !delivered(); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if !delivered() {
		t.Fatalf("the waiting message was not delivered after %d pages", f.count())
	}
	time.Sleep(30 * time.Millisecond)
	if f.count() != 2 {
		t.Fatalf("group 95 was asked %d times, want 2 (no more once nothing waits)", f.count())
	}
}

func TestGroup95IsReadNoFurtherBackThanTheWaitingMessage(t *testing.T) {
	fastReading(t)
	p, _ := testProvider(t)
	collect(t, p, true)
	at := time.Now().Add(-time.Hour)
	f := &moreThreadsFake{}
	for i := int64(0); i < 5; i++ {
		ms := at.Add(time.Duration(1-i) * 40 * time.Minute).UnixMilli() // +40m, at, -40m, ...
		f.pages = append(f.pages, func() (*socket.KeyStoreData, *table.LSTable) {
			return &socket.KeyStoreData{MinLastActivityTimestampMs: ms, MinThreadKey: 10 - i, HasMoreBefore: true}, otherThread(300000000000000 + i)
		})
	}
	p.moreThreads = f.fetch
	waitInIntake(t, p, at)
	go p.encryptedReadOn(p.alive())
	time.Sleep(100 * time.Millisecond)
	// Pages asked from +40m and from the message's own time list every chat active since it; no third.
	if f.count() != 2 {
		t.Fatalf("group 95 was asked %d times, want 2", f.count())
	}
}
