package meta

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func rowsWith(v *memVault, prefix string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for name := range v.rows {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}
	return n
}

func delivered(got []provider.Event, id string) int {
	n := 0
	for _, e := range got {
		if e.Kind == provider.EventMessage && e.Message.ID == id {
			n++
		}
	}
	return n
}

// Criterion 13: an unencrypted request is dropped: nothing of it is queued, held, set aside or handed over.
func TestAnUnencryptedRequestLeavesNothing(t *testing.T) {
	for _, order := range []string{"thread first", "message first"} {
		p, v := testProvider(t)
		got := collect(t, p, true)
		msg := &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{lsMessage("mid.1", 200000000000001, 1000, "stranger")}}
		tables := []*table.LSTable{inbox(table.ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0), msg}
		if order == "message first" {
			tables[0], tables[1] = tables[1], tables[0]
		}
		for _, tbl := range tables {
			run(t, p, tbl)
		}
		time.Sleep(20 * time.Millisecond)
		if delivered(got(), "mid.1") != 0 || rowsWith(v, "s:") != 0 || len(p.requests) != 0 {
			t.Fatalf("%s: %d delivered, rows %v", order, delivered(got(), "mid.1"), v.rows)
		}
	}
}

// Criterion 13: a request is accepted only by a row that says so; each row both ways, in both orders.
func TestOnlyTheRowsThatSaySoAcceptARequest(t *testing.T) {
	const key = 200000000000001
	threadRow := func(folder string) *table.LSTable {
		return &table.LSTable{LSDeleteThenInsertThread: []*table.LSDeleteThenInsertThread{{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: folder}}}
	}
	request := func(status int64) *table.LSTable {
		return &table.LSTable{LSDeleteThenInsertMessageRequest: []*table.LSDeleteThenInsertMessageRequest{{ThreadKey: key, MessageRequestStatus: status}}}
	}
	for _, c := range []struct {
		name   string
		rows   []*table.LSTable
		accept bool
	}{
		{"thread row, inbox", []*table.LSTable{threadRow("inbox")}, true},
		{"thread row, archived", []*table.LSTable{threadRow("archived")}, true},
		{"thread row, pending", []*table.LSTable{threadRow("pending")}, false},
		{"thread row, other", []*table.LSTable{threadRow("other")}, false},
		{"update row, inbox", []*table.LSTable{{LSUpdateOrInsertThread: []*table.LSUpdateOrInsertThread{{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: "inbox"}}}}, true},
		{"update row, pending", []*table.LSTable{{LSUpdateOrInsertThread: []*table.LSUpdateOrInsertThread{{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: "pending"}}}}, false},
		{"verify row, inbox", []*table.LSTable{{LSVerifyThreadExists: []*table.LSVerifyThreadExists{{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: "inbox"}}}}, true},
		{"verify row, pending", []*table.LSTable{{LSVerifyThreadExists: []*table.LSVerifyThreadExists{{ThreadKey: key, ThreadType: table.ONE_TO_ONE, FolderName: "pending"}}}}, false},
		{"move to inbox", []*table.LSTable{{LSMoveThreadToInboxAndUpdateParent: []*table.LSMoveThreadToInboxAndUpdateParent{{ThreadKey: key}}}}, true},
		{"request row, status 0, alone", []*table.LSTable{request(0)}, false},
		{"request row, status 1, alone", []*table.LSTable{request(1)}, false},
		{"request row, status 0, and inbox", []*table.LSTable{request(0), threadRow("inbox")}, true},
		{"request row, status 1, and pending", []*table.LSTable{request(1), threadRow("pending")}, false},
		{"move to encryption alone", []*table.LSTable{{LSMoveThreadToE2EECutoverFolder: []*table.LSMoveThreadToE2EECutoverFolder{{ThreadKey: key}}}}, false},
	} {
		orders := [][]*table.LSTable{c.rows}
		if len(c.rows) == 2 {
			orders = append(orders, []*table.LSTable{c.rows[1], c.rows[0]})
		}
		for _, rows := range orders {
			p, _ := testProvider(t)
			_ = collect(t, p, true)
			run(t, p, inbox(table.ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0))
			for _, r := range rows {
				run(t, p, r)
			}
			th, _ := p.threadOf(peer)
			if accepted := th.Folder == provider.FolderInbox || th.Folder == provider.FolderArchive; accepted != c.accept {
				t.Errorf("%s: folder %q", c.name, th.Folder)
			}
		}
	}
	// A chat in the inbox is not made a request by a request row, nor by a move to the inbox.
	p, _ := testProvider(t)
	_ = collect(t, p, true)
	run(t, p, inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	run(t, p, request(1))
	if th, _ := p.threadOf(peer); th.Folder != provider.FolderInbox {
		t.Fatalf("%q", th.Folder)
	}
}

// "Message requests": an encrypted request waits encrypted in the vault, shown to nobody, also across a
// restart, and is delivered once when it is accepted; also when it came before its chat was known.
func TestAnEncryptedRequestIsHeldAndDeliveredOnceAccepted(t *testing.T) {
	for _, order := range []string{"thread first", "message first"} {
		p, v := testProvider(t)
		got := collect(t, p, true)
		pending := inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0)
		if order == "thread first" {
			run(t, p, pending)
		}
		if !p.handleE2EE(fb("e1", text("hello"))) {
			t.Fatal("refused")
		}
		if order == "message first" {
			run(t, p, pending)
		}
		deadline := time.Now().Add(2 * time.Second)
		for rowsWith(v, requestPrefix) != 1 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if delivered(got(), "e1") != 0 || rowsWith(v, requestPrefix) != 1 || rowsWith(v, intakePrefix) != 0 || p.Waiting().Count != 0 {
			t.Fatalf("%s: not held: %d delivered, rows %d", order, delivered(got(), "e1"), len(v.rows))
		}
		// A restart: the held row is read back from the vault.
		q, _ := testProvider(t)
		q.vault = v
		got = collect(t, q, true)
		q.loadRequests(v.rows)
		run(t, q, pending)
		if len(q.requests) != 1 || delivered(got(), "e1") != 0 {
			t.Fatalf("%s: %d held after the restart", order, len(q.requests))
		}
		run(t, q, &table.LSTable{LSMoveThreadToInboxAndUpdateParent: []*table.LSMoveThreadToInboxAndUpdateParent{{ThreadKey: 200000000000001}}})
		run(t, q, &table.LSTable{})
		if delivered(got(), "e1") != 1 || rowsWith(v, requestPrefix) != 0 || len(q.requests) != 0 {
			t.Fatalf("%s: delivered %d, held rows %d", order, delivered(got(), "e1"), rowsWith(v, requestPrefix))
		}
		if q.RequestsDropped() != 0 {
			t.Fatal("an accepted request counted as dropped")
		}
	}
}

// "Message requests": when the chat becomes spam or is deleted, what was held is deleted, and not counted.
func TestAHeldRequestGoesWithASpamOrDeletedChat(t *testing.T) {
	for name, tbl := range map[string]*table.LSTable{
		"spam":    {LSDeleteThenInsertThread: []*table.LSDeleteThenInsertThread{{ThreadKey: 200000000000001, ThreadType: table.ENCRYPTED_OVER_WA_ONE_TO_ONE, FolderName: "spam"}}},
		"deleted": {LSDeleteThread: []*table.LSDeleteThread{{ThreadKey: 200000000000001}}},
	} {
		p, v := testProvider(t)
		got := collect(t, p, true)
		run(t, p, inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0))
		if !p.handleE2EE(fb("e1", text("hello"))) || rowsWith(v, requestPrefix) != 1 {
			t.Fatal("not held")
		}
		run(t, p, tbl)
		if rowsWith(v, requestPrefix) != 0 || len(p.requests) != 0 || delivered(got(), "e1") != 0 || p.RequestsDropped() != 0 {
			t.Fatalf("%s: %d rows left", name, rowsWith(v, requestPrefix))
		}
	}
}

func heldRow(thread string, n int, at time.Time, size int) request {
	return request{name: requestPrefix + thread + ":" + string(rune('a'+n%26)) + time.Duration(n).String(), row: intakeRow{ThreadID: thread, At: at.UnixMilli() + int64(n)}, size: size}
}

// Edge cases 7.2, "Held requests": 30 days; a chat's own oldest at its limit; at the account's, the oldest
// of the chat that holds most; one chat's 101 push out nothing of another request.
func TestHeldRequestsKeepTheirLimits(t *testing.T) {
	now := time.Now()
	var all []request
	for i := 0; i < 101; i++ {
		all = append(all, heldRow("a", i, now.Add(-time.Hour), 100))
	}
	all = append(all, heldRow("b", 0, now.Add(-2*time.Hour), 100))
	sortRequests(all)
	kept, gone := trimRequests(all, now)
	if len(gone) != 1 || !gone[heldRow("a", 0, now, 0).name] || len(kept) != 101 {
		t.Fatalf("101 of one chat: %v", gone)
	}
	// 1,001 across 11 chats: one goes, the oldest of the chat that holds most.
	all = nil
	for c := 0; c < 11; c++ {
		n := 91
		if c == 3 {
			n = 92
		}
		for i := 0; i < n && len(all) < 1001; i++ {
			all = append(all, heldRow(string(rune('k'+c)), i, now.Add(-time.Duration(c)*time.Minute), 10))
		}
	}
	sortRequests(all)
	_, gone = trimRequests(all, now)
	if len(gone) != len(all)-1000 || !gone[heldRow(string(rune('k'+3)), 0, now, 0).name] {
		t.Fatalf("the account's limit took %v of %d", gone, len(all))
	}
	// Bytes: 256 KiB a chat, 2 MiB an account; and 30 days.
	all = []request{heldRow("a", 0, now, 200<<10), heldRow("a", 1, now, 100<<10), heldRow("b", 0, now.Add(-31*24*time.Hour), 10)}
	sortRequests(all)
	_, gone = trimRequests(all, now)
	if len(gone) != 2 || !gone[all[0].name] || !gone[heldRow("a", 0, now, 0).name] {
		t.Fatalf("bytes and age: %v", gone)
	}
	all = nil
	for c := 0; c < 9; c++ {
		all = append(all, heldRow(string(rune('k'+c)), 0, now, 250<<10))
	}
	sortRequests(all)
	if _, gone = trimRequests(all, now); len(gone) != 1 {
		t.Fatalf("2 MiB: %v", gone)
	}
}

// requestsDropped: what goes by a limit is counted in the vault, survives a restart, and is taken off once told.
func TestRequestsDroppedIsKeptUntilTold(t *testing.T) {
	p, v := testProvider(t)
	_ = collect(t, p, true)
	run(t, p, inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "pending", table.FEMALE_SINGULAR, 0))
	for i := 0; i < 103; i++ {
		if !p.handleE2EE(fb("e"+time.Duration(i).String(), text("x"))) {
			t.Fatal("refused: a held request must never stop the account")
		}
	}
	if rowsWith(v, requestPrefix) != 100 || p.RequestsDropped() != 3 || p.Waiting().Full {
		t.Fatalf("%d held, %d dropped", rowsWith(v, requestPrefix), p.RequestsDropped())
	}
	var n int
	if json.Unmarshal(v.rows[requestsDropped], &n) != nil || n != 3 {
		t.Fatalf("not in the vault: %s", v.rows[requestsDropped])
	}
	q, _ := testProvider(t)
	q.vault = v
	q.loadRequests(v.rows)
	if q.RequestsDropped() != 3 || len(q.requests) != 100 {
		t.Fatal("lost at a restart")
	}
	if !q.RequestsLanded(t.Context(), 3) || q.RequestsDropped() != 0 || json.Unmarshal(v.rows[requestsDropped], &n) != nil || n != 0 {
		t.Fatal("not taken off")
	}
}
