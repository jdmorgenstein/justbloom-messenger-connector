package meta

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func listen(p *Provider) (told *[]string) {
	told = &[]string{}
	p.OnSeen(func(what, id string) { *told = append(*told, what+" "+id) })
	return
}

func archived(parent int64) *table.LSTable {
	return &table.LSTable{LSUpdateOrInsertThread: []*table.LSUpdateOrInsertThread{{ThreadKey: 200000000000009, FolderName: "archived", ParentThreadKey: parent}}}
}

// Criterion 27, d2: one request, from the position Meta gave, and what came of it. Nothing is asked twice, and nothing is guessed.
func TestAPageIsAskedForOnce(t *testing.T) {
	old := rangeWait
	rangeWait = 50 * time.Millisecond
	defer func() { rangeWait = old }()
	inboxRange := &table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, ParentThreadKey: -1, MinLastActivityTimestampMS: 777, MinThreadKey: 42, HasMoreBefore: true}
	moved := &table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, ParentThreadKey: -1, MinLastActivityTimestampMS: 500, MinThreadKey: 41, HasMoreBefore: true}
	tbl := func(list ...*table.LSUpsertSyncGroupThreadsRange) *table.LSTable {
		return &table.LSTable{LSUpsertSyncGroupThreadsRange: list}
	}
	unnamed := func(r table.LSUpsertInboxThreadsRange) *table.LSTable {
		r.SyncGroup = 1
		return &table.LSTable{LSUpsertInboxThreadsRange: []*table.LSUpsertInboxThreadsRange{&r}}
	}
	for _, x := range []struct {
		name   string
		folder provider.Folder
		known  *table.LSTable // what the connection brought
		answer *table.LSTable
		err    error
		push   *table.LSTable // what comes right after the answer
		want   provider.Reading
		task   *socket.FetchThreadsTask
	}{
		{"the further page", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, nil, nil,
			provider.Reading{Asked: true, Answered: true, Range: true}, &socket.FetchThreadsTask{ParentThreadKey: -1, ReferenceThreadKey: 42, ReferenceActivityTimestamp: 777, SyncGroup: 1, Cursor: ""}},
		{"nothing before", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, MinThreadKey: 42}}}, nil, nil, nil, provider.Reading{NoMore: true}, nil},
		{"another sync group's range", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 95, MinThreadKey: 42}}}, &table.LSTable{}, nil, nil,
			provider.Reading{Asked: true, First: true}, &socket.FetchThreadsTask{ParentThreadKey: -1, ReferenceActivityTimestamp: 9999999999999, SyncGroup: 1, Cursor: ""}},
		{"a range that is loading", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, MinThreadKey: 42, IsLoadingBefore: true}}}, &table.LSTable{}, nil, nil,
			provider.Reading{Asked: true, First: true}, nil},
		{"an answer of something else", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, ParentThreadKey: -5, MinThreadKey: 1, HasMoreBefore: true}, {SyncGroup: 95, ParentThreadKey: -1, MinThreadKey: 1, HasMoreBefore: true}}}, nil, nil,
			provider.Reading{Asked: true}, nil},
		{"chats and no range", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, &table.LSTable{LSDeleteThenInsertThread: []*table.LSDeleteThenInsertThread{{ThreadKey: 5, FolderName: "inbox", ParentThreadKey: -1}}}, nil, nil,
			provider.Reading{Asked: true, Answered: true, Chats: 1}, nil},
		{"a range that is pushed", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, &table.LSTable{}, nil, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{moved}},
			provider.Reading{Asked: true, Answered: true, Range: true, Pushed: true}, nil},
		// Code review R4.
		{"pushed with the same position", provider.FolderInbox, tbl(inboxRange), &table.LSTable{}, nil, tbl(inboxRange), provider.Reading{Asked: true}, nil},
		{"pushed with the same position, and no name", provider.FolderInbox, tbl(inboxRange), &table.LSTable{}, nil, unnamed(table.LSUpsertInboxThreadsRange{MinThreadKey: 42, MinLastActivityTimestampMs: 777, HasMoreBefore: true}), provider.Reading{Asked: true}, nil},
		{"pushed further on", provider.FolderInbox, tbl(inboxRange), &table.LSTable{}, nil, tbl(&table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, ParentThreadKey: -1, MinLastActivityTimestampMS: 900, MinThreadKey: 43, HasMoreBefore: true}), provider.Reading{Asked: true}, nil},
		{"more by its name, none by no name", provider.FolderInbox, tbl(inboxRange, &table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1}), tbl(moved), nil, nil, provider.Reading{Asked: true, Answered: true, Range: true}, &socket.FetchThreadsTask{ParentThreadKey: -1, ReferenceThreadKey: 42, ReferenceActivityTimestamp: 777, SyncGroup: 1, Cursor: ""}},
		{"none by no name, more by its name", provider.FolderInbox, tbl(&table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1}, inboxRange), tbl(moved), nil, nil, provider.Reading{Asked: true, Answered: true, Range: true}, nil},
		{"none by its name, more by no name", provider.FolderInbox, tbl(&table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, ParentThreadKey: -1}, &table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, HasMoreBefore: true, MinThreadKey: 3}), nil, nil, nil, provider.Reading{NoMore: true}, nil},
		{"only one with no name", provider.FolderInbox, unnamed(table.LSUpsertInboxThreadsRange{MinThreadKey: 42, MinLastActivityTimestampMs: 777, HasMoreBefore: true}), tbl(moved), nil, nil, provider.Reading{Asked: true, Answered: true, Range: true}, &socket.FetchThreadsTask{ParentThreadKey: -1, ReferenceThreadKey: 42, ReferenceActivityTimestamp: 777, SyncGroup: 1, Cursor: ""}},
		{"a failed task", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, &table.LSTable{LSHandleFailedTask: []*table.LSHandleFailedTask{{}}, LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, nil, nil,
			provider.Reading{Asked: true, Failed: true}, nil},
		{"no answer", provider.FolderInbox, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, nil, errors.New("no answer"), nil, provider.Reading{Asked: true}, nil},
		{"no place for the archive", provider.FolderArchive, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, nil, nil, nil, provider.Reading{NoPlace: true}, nil},
		{"an archived chat in the inbox's place", provider.FolderArchive, archived(-1), nil, nil, nil, provider.Reading{NoPlace: true}, nil},
		{"the archive", provider.FolderArchive, archived(-77), &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange, {SyncGroup: 1, ParentThreadKey: -77, MinThreadKey: 1}}}, nil, nil,
			provider.Reading{Asked: true, Answered: true, Range: true}, &socket.FetchThreadsTask{ParentThreadKey: -77, ReferenceActivityTimestamp: 9999999999999, SyncGroup: 1, Cursor: ""}},
		{"the archive, whose range was known, with no answer", provider.FolderArchive, &table.LSTable{LSUpdateOrInsertThread: archived(-77).LSUpdateOrInsertThread, LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, ParentThreadKey: -77, MinThreadKey: 1}}}, &table.LSTable{}, nil, nil, provider.Reading{Asked: true}, nil},
		{"the archive, answered with the inbox", provider.FolderArchive, archived(-77), &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{inboxRange}}, nil, nil, provider.Reading{Asked: true}, nil},
		{"the archive, by its range's name", provider.FolderArchive, &table.LSTable{LSUpdateThreadsRangesV2: []*table.LSUpdateThreadsRangesV2{{FolderName: "archived", ParentThreadKey: -77}}}, &table.LSTable{LSUpdateThreadsRangesV2: []*table.LSUpdateThreadsRangesV2{{FolderName: "archived", ParentThreadKey: -77, MinThreadKey: 1}}}, nil, nil,
			provider.Reading{Asked: true, Answered: true, Range: true}, nil},
	} {
		p, _ := testProvider(t)
		listen(p)
		p.tellTable(SeenLoad, x.known)
		tasks := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) {
			if x.push != nil {
				time.AfterFunc(10*time.Millisecond, func() { p.tellTable(SeenPush, x.push) })
			}
			return x.answer, x.err
		}}
		p.tasks = tasks
		got, _ := p.ReadOn(context.Background(), x.folder)
		if got != x.want {
			t.Errorf("%s: %+v", x.name, got)
		}
		if n := len(tasks.got); n != map[bool]int{true: 1}[x.want.Asked] {
			t.Errorf("%s: %d requests", x.name, n)
		}
		if x.task != nil && *tasks.got[0].(*socket.FetchThreadsTask) != *x.task {
			t.Errorf("%s: %+v", x.name, tasks.got[0])
		}
	}
	p, _ := testProvider(t)
	if got, err := p.ReadOn(context.Background(), provider.FolderInbox); err == nil || got.Asked {
		t.Error("with no connection nothing is asked")
	}
}

// What a page brings is taken like anything else Meta sends: committed, and counted as what was handed over.
func TestAPageIsTaken(t *testing.T) {
	old := rangeWait
	rangeWait = time.Millisecond
	defer func() { rangeWait = old }()
	p, v := testProvider(t)
	told := listen(p)
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.p", SenderId: 200000000000001, TimestampMs: 1000, Text: "page"}}
	p.tasks = &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return tbl, nil }}
	if _, err := p.ReadOn(context.Background(), provider.FolderInbox); err != nil || count(v, "mid.p") == 0 {
		t.Fatal("it is in no vault", err)
	}
	if !slices.Equal(*told, []string{"pushed 200000000000001:mid.p"}) {
		t.Fatal(*told)
	}
}

// Nobody listens in production: then nothing is told, and the adapter does the same. Ranges and places are kept,
// because the reading on of step 5 reads from them.
func TestWithNobodyListeningNothingIsNoted(t *testing.T) {
	p, _ := testProvider(t)
	p.tellTable(SeenLoad, archived(-77))
	if p.parents["archived"] != -77 {
		t.Fatal("the archive's place was not kept")
	}
	// Which way a message came: in the inbox page, handed over, or fetched for a gap.
	told := listen(p)
	p.tasks = &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) {
		p.end()
		return &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{{ThreadKey: 3, MessageId: "mid.gap"}}}, nil
	}}
	p.gaps["200000000000001"] = &gap{Key: 200000000000001}
	life := p.alive()
	p.gapLoop(life)
	q, _ := testProvider(t)
	toldQ := listen(q)
	q.handleMeta(context.Background(), &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{{ThreadKey: 4, MessageId: "mid.push"}}})
	if !slices.Equal(*told, []string{"gap 3:mid.gap"}) || !slices.Equal(*toldQ, []string{"pushed 4:mid.push"}) {
		t.Fatal(*told, *toldQ)
	}
}

// Code review R4: what comes with the archive's answer changes nothing of the inbox's, whatever its rows say.
func TestTheArchivesAnswerIsNoRangeOfTheInbox(t *testing.T) {
	old := rangeWait
	rangeWait = 20 * time.Millisecond
	defer func() { rangeWait = old }()
	more := &table.LSUpsertSyncGroupThreadsRange{SyncGroup: 1, ParentThreadKey: -1, MinLastActivityTimestampMS: 777, MinThreadKey: 42, HasMoreBefore: true}
	p, _ := testProvider(t)
	listen(p)
	p.tellTable(SeenLoad, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{more}})
	p.tellTable(SeenLoad, archived(-77))
	tasks := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) {
		return &table.LSTable{
			LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{{SyncGroup: 1, ParentThreadKey: -77, MinThreadKey: 9}, {SyncGroup: 1, ParentThreadKey: -1}},
			LSUpsertInboxThreadsRange:     []*table.LSUpsertInboxThreadsRange{{SyncGroup: 1, MinThreadKey: 9}}}, nil
	}}
	p.tasks = tasks
	if got, err := p.ReadOn(context.Background(), provider.FolderArchive); err != nil || !got.Range {
		t.Fatal(got, err)
	}
	if got, _ := p.ReadOn(context.Background(), provider.FolderInbox); !got.Asked || got.NoMore || len(tasks.got) != 2 {
		t.Fatalf("%+v", got)
	}
	// Nor does one that comes later, in a table of its own, with no name.
	p, _ = testProvider(t)
	listen(p)
	p.tellTable(SeenLoad, &table.LSTable{LSUpsertSyncGroupThreadsRange: []*table.LSUpsertSyncGroupThreadsRange{more}})
	p.tellTable(SeenPush, &table.LSTable{LSUpsertInboxThreadsRange: []*table.LSUpsertInboxThreadsRange{{SyncGroup: 1}}})
	p.tasks = &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return &table.LSTable{}, nil }}
	if got, _ := p.ReadOn(context.Background(), provider.FolderInbox); !got.Asked || got.NoMore {
		t.Fatalf("%+v", got)
	}
}

// Code review R3: the pinned bridge takes a gap's answer from what is pushed. What is pushed of that stretch of that chat,
// as a page, after it was asked for, was fetched; anything else was not.
func TestAGapsAnswerThatIsPushedWasFetched(t *testing.T) {
	const key = int64(200000000000001)
	p, _ := testProvider(t)
	told := &said{}
	p.OnSeen(told.add)
	p.apply(inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	collect(t, p, true)
	page := func(id string, key, at int64) *table.LSTable {
		return &table.LSTable{LSInsertNewMessageRange: []*table.LSInsertNewMessageRange{{ThreadKey: key, MinTimestampMs: at, MinMessageId: id, HasMoreBefore: true}},
			LSUpsertMessage: []*table.LSUpsertMessage{{ThreadKey: key, MessageId: id, SenderId: key, TimestampMs: at, Text: "x"}}}
	}
	p.handleMeta(p.alive(), page("mid.before", key, 4500)) // nothing was asked for yet
	p.mu.Lock()
	p.gaps[idOf(key)] = &gap{Key: key, Until: 1000, RefTime: 5000, RefID: "mid.ref", At: 1}
	p.mu.Unlock()
	life := p.alive()
	p.tasks = &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) {
		defer p.end()
		p.handleMeta(life, page("mid.fetched", key, 4000))
		p.handleMeta(life, page("mid.newer", key, 6000))
		p.handleMeta(life, page("mid.older", key, 900))
		p.handleMeta(life, page("mid.other", key+1, 4000))
		p.handleMeta(life, &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{{ThreadKey: key, MessageId: "mid.live", TimestampMs: 4000}}})
		return &table.LSTable{}, nil
	}}
	p.gapLoop(life)
	if n := told.count("gap "); n != 1 || told.count("gap 200000000000001:mid.fetched") != 1 || told.count("pushed ") != 5 {
		t.Fatal(told.all())
	}
}

// k and m: what comes on the push stream is told once messagix says that it is connected, and never after a resync.
func TestWhatComesOnThePushStreamIsTold(t *testing.T) {
	p, _ := testProvider(t)
	told := &said{}
	p.OnSeen(told.add)
	push := func() int {
		p.handleMeta(p.alive(), &table.LSTable{})
		return told.count(SeenLive)
	}
	if push() != 0 {
		t.Fatal("an answer to messagix's own sync was taken for a push")
	}
	p.handleMeta(p.alive(), &messagix.ConnectedEvent{})
	if push() != 1 {
		t.Fatal("a push was not told")
	}
	p.handleMeta(p.alive(), &messagix.TransientDisconnectEvent{})
	if push() != 1 {
		t.Fatal("what comes before it is connected again is its sync's")
	}
	p.handleMeta(p.alive(), &messagix.ReconnectedEvent{})
	if push() != 2 {
		t.Fatal("a push was not told")
	}
	p.handleMeta(p.alive(), &table.LSTable{LSExecuteFirstBlockForSyncTransaction: []*table.LSExecuteFirstBlockForSyncTransaction{{DatabaseID: 1, SyncStatus: table.SyncStatusResync}}})
	if push() != 2 {
		t.Fatal("after a resync nothing is told for certain")
	}
}
