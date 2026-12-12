package meta

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
)

// The reading on of step 5: the loop, the archive's place, the mark, a page asked again, and 30 minutes as waiting.

const archivePlace = 555

func fastReading(t *testing.T) {
	oldGap, oldWait := pageGap, rangeWait
	pageGap, rangeWait = time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { pageGap, rangeWait = oldGap, oldWait })
}

func syncRange(parent, ms, key int64, more bool) *table.LSTable {
	return &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, ParentThreadKey: parent, MinLastActivityTimestampMS: ms, MinThreadKey: key, HasMoreBefore: more}}}
}

// asked lists the folder each page was asked of, and from where.
func asked(f *fakeTasks) (out []socket.FetchThreadsTask) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.got {
		out = append(out, *t.(*socket.FetchThreadsTask))
	}
	return
}

func markOf(t *testing.T, v *memVault) time.Time {
	t.Helper()
	var at time.Time
	if err := json.Unmarshal(v.rows[markRow], &at); err != nil {
		t.Fatalf("no mark in the vault: %v", err)
	}
	return at
}

func TestTheInboxThenTheArchiveAreReadOnAndTheMarkMovesToTheStart(t *testing.T) {
	fastReading(t)
	p, v := testProvider(t)
	live := time.Now().Add(-48 * time.Hour)
	p.liveStart = live
	p.parents = map[string]int64{"archived": archivePlace}
	p.ranges = map[int64]threadRange{inboxParent: {time: time.Now().UnixMilli(), key: 9, more: true}}
	older := live.Add(-2 * time.Hour).UnixMilli()
	f := &fakeTasks{answer: func(task socket.Task) (*table.LSTable, error) {
		if task.(*socket.FetchThreadsTask).ParentThreadKey == archivePlace {
			return syncRange(archivePlace, live.UnixMilli(), 3, false), nil
		}
		return syncRange(0, older, 4, true), nil
	}}
	p.tasks = f
	start := time.Now()
	p.readingLoop(context.Background(), start)
	got := asked(f)
	if len(got) != 2 || got[0].ParentThreadKey != inboxParent || got[0].ReferenceThreadKey != 9 || got[1].ParentThreadKey != archivePlace || got[1].ReferenceActivityTimestamp != firstPage.time {
		t.Fatalf("asked %+v: want the inbox from what the connection brought, then the archive from its first page", got)
	}
	if !markOf(t, v).Equal(start) {
		t.Fatalf("the mark is %v, want the connection's start %v", markOf(t, v), start)
	}
	var a archiveState
	if err := json.Unmarshal(v.rows[archiveRow], &a); err != nil || a.Place != archivePlace || !a.ReadBack {
		t.Fatalf("archive row %s: want its place and read back", v.rows[archiveRow])
	}
	if p.ArchiveUnread() {
		t.Fatal("an archive read back to the live start is not unread")
	}
	// A restart knows the place and the mark from the vault.
	q, _ := testProvider(t)
	q.loadReading(v.rows)
	if q.parents["archived"] != archivePlace || !q.archiveRead || !q.mark.Equal(start) {
		t.Fatalf("restored place %d, read %v, mark %v", q.parents["archived"], q.archiveRead, q.mark)
	}
}

// Until Meta has named it, the archive is not asked for and holds up neither the reading nor the mark.
func TestAnUnnamedArchiveIsNotAskedForAndIsUnread(t *testing.T) {
	fastReading(t)
	p, v := testProvider(t)
	p.liveStart = time.Now().Add(-48 * time.Hour)
	f := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return syncRange(0, 1, 4, false), nil }}
	p.tasks = f
	start := time.Now()
	p.readingLoop(context.Background(), start)
	if got := asked(f); len(got) != 1 || got[0].ParentThreadKey != inboxParent || got[0].ReferenceActivityTimestamp != firstPage.time {
		t.Fatalf("asked %+v: want the inbox's first page only", got)
	}
	if !markOf(t, v).Equal(start) || !p.ArchiveUnread() {
		t.Fatal("the mark moves, and the archive is told unread")
	}
	if _, ok := v.rows[archiveRow]; ok {
		t.Fatal("no place to keep")
	}
}

// Until it has once been read back to the live start, every reading of the archive goes that far, whatever the mark.
func TestTheArchiveIsReadBackToTheLiveStartOnce(t *testing.T) {
	fastReading(t)
	live := time.Now().Add(-30 * 24 * time.Hour)
	mark := time.Now().Add(-time.Hour)
	pages := func(f *fakeTasks) (n int) {
		for _, x := range asked(f) {
			if x.ParentThreadKey == archivePlace {
				n++
			}
		}
		return
	}
	for _, readBack := range []bool{false, true} {
		p, _ := testProvider(t)
		p.liveStart, p.mark, p.archiveRead, p.archiveKept = live, mark, readBack, archivePlace
		p.parents = map[string]int64{"archived": archivePlace}
		n := 0
		f := &fakeTasks{answer: func(task socket.Task) (*table.LSTable, error) {
			if task.(*socket.FetchThreadsTask).ParentThreadKey != archivePlace {
				return syncRange(0, 1, 4, false), nil
			}
			n++
			// Ten days old: past the mark by more than an hour, not yet at the live start. Then past it.
			at := time.Now().Add(-10 * 24 * time.Hour)
			if n > 1 {
				at = live.Add(-2 * time.Hour)
			}
			return syncRange(archivePlace, at.UnixMilli(), int64(n), true), nil
		}}
		p.tasks = f
		p.readingLoop(context.Background(), time.Now())
		if want := map[bool]int{false: 2, true: 1}[readBack]; pages(f) != want {
			t.Fatalf("read back %v: %d pages of the archive, want %d", readBack, pages(f), want)
		}
	}
}

// As built messagix moves its position before the connector has the page: one not committed is asked for again.
func TestAPageNotCommittedIsAskedForAgain(t *testing.T) {
	fastReading(t)
	p, v := testProvider(t)
	p.liveStart = time.Now().Add(-48 * time.Hour)
	p.ranges = map[int64]threadRange{inboxParent: {time: time.Now().UnixMilli(), key: 9, more: true}}
	n := 0
	f := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) {
		n++
		v.mu.Lock()
		v.fail = n == 1
		v.mu.Unlock()
		tbl := syncRange(0, 1, int64(10+n), false)
		tbl.LSInsertMessage = unknownChat(n, "a page's message").LSInsertMessage
		return tbl, nil
	}}
	p.tasks = f
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.readingLoop(ctx, time.Now())
	got := asked(f)
	if len(got) != 2 || got[0] != got[1] {
		t.Fatalf("asked %+v: want the same page twice", got)
	}
	if count(v, "a page's message") != 1 {
		t.Fatal("the page asked again is committed")
	}
	if _, ok := v.rows[markRow]; !ok {
		t.Fatal("the reading ended")
	}
}

// A reading that has not ended after 30 minutes counts as one in waiting; one that ended does not.
func TestAReadingOverThirtyMinutesCountsAsWaiting(t *testing.T) {
	p, _ := testProvider(t)
	p.reading = time.Now().Add(-29 * time.Minute)
	if w := p.Waiting(); w.Count != 0 {
		t.Fatalf("29 minutes: %+v", w)
	}
	p.reading = time.Now().Add(-31 * time.Minute)
	if w := p.Waiting(); w.Count != 1 || !w.Since.Equal(p.reading) {
		t.Fatalf("31 minutes: %+v", w)
	}
	p.reading = time.Time{}
	if w := p.Waiting(); w.Count != 0 {
		t.Fatalf("ended: %+v", w)
	}
}

// The mark never goes back, and one that cannot be opened counts as the live start.
func TestAMarkThatCannotBeOpenedIsTheLiveStart(t *testing.T) {
	p, _ := testProvider(t)
	p.loadReading(map[string][]byte{markRow: []byte("not a time")})
	p.liveStart = time.Now().Add(-time.Hour)
	if got := p.markNow(); !got.Equal(p.liveStart) {
		t.Fatalf("mark %v", got)
	}
}

// After the reading ended the mark goes on moving with what comes on Lightspeed's own push stream once it is committed:
// never past Meta's time in it nor past when it came; not while a push is uncommitted; not from what came before the
// stream (an answer, the load); and after messagix's own reconnect, not until what came since its cursor is committed.
func TestTheMarkFollowsCommittedPushes(t *testing.T) {
	p, v := testProvider(t)
	start := time.Now().Add(-time.Hour)
	p.liveStart, p.mark = start.Add(-time.Hour), start
	push := func(at time.Time, n int) *table.LSTable {
		tbl := unknownChat(n, "pushed")
		tbl.LSInsertMessage[0].TimestampMs = at.UnixMilli()
		return tbl
	}
	ctx := context.Background()
	t1 := start.Add(10 * time.Minute).Truncate(time.Millisecond)
	p.handleMeta(ctx, push(t1, 1)) // not on the push stream yet
	p.markStep(ctx)
	if !p.mark.Equal(start) {
		t.Fatalf("moved with a table from before the stream: %v", p.mark)
	}
	p.handleMeta(ctx, &messagix.ConnectedEvent{})
	p.handleMeta(ctx, push(t1, 2))
	p.markStep(ctx)
	if !p.mark.Equal(t1) || !markOf(t, v).Equal(t1) {
		t.Fatalf("mark %v, want Meta's time %v, committed", p.mark, t1)
	}
	// Meta's time ahead of when it came: the mark stops at when it came.
	before := time.Now()
	p.handleMeta(ctx, push(time.Now().Add(time.Hour), 3))
	p.markStep(ctx)
	if p.mark.Before(before) || p.mark.After(time.Now()) {
		t.Fatalf("mark %v is past when the push came", p.mark)
	}
	held := p.mark
	// A push not committed holds it.
	v.mu.Lock()
	v.fail = true
	v.mu.Unlock()
	done := make(chan struct{})
	go func() { p.handleMeta(ctx, push(time.Now(), 4)); close(done) }()
	time.Sleep(50 * time.Millisecond)
	p.markStep(ctx)
	if !p.mark.Equal(held) {
		t.Fatal("moved while a push is uncommitted")
	}
	v.mu.Lock()
	v.fail = false
	v.mu.Unlock()
	<-done
	// messagix's own reconnect: still until the next push is committed.
	p.handleMeta(ctx, &messagix.ReconnectedEvent{})
	p.mu.Lock()
	p.pushAt = time.Now()
	p.mu.Unlock()
	p.markStep(ctx)
	if !p.mark.Equal(held) {
		t.Fatal("moved before what came since the cursor was committed")
	}
	p.handleMeta(ctx, push(time.Now(), 5))
	p.markStep(ctx)
	if p.catchingUp || !p.mark.After(held) {
		t.Fatal("the mark goes on once that is committed")
	}
}
