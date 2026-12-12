package meta

import (
	"context"
	"testing"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"
	"go.mau.fi/whatsmeow/types/events"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// tally counts what was handed over, and whether a message's text was.
func tally(evs []provider.Event) (edits, unsends, messages int) {
	for _, e := range evs {
		switch e.Kind {
		case provider.EventEdit:
			edits++
		case provider.EventUnsend:
			unsends++
		case provider.EventMessage:
			messages++
		}
	}
	return
}

// T120 criterion 13 ("Message requests"): a chat that moved to spam or requests after the session took a
// message of it (its provider.TookRow marker) passes on its edits and unsends, and nothing else: a message
// that came after the move is neither handed over nor left in the vault. Of a chat nothing was taken of,
// nothing passes. Lightspeed rows, encrypted events, and rows that waited for their chat in the intake.
func TestAMovedChatPassesOnOnlyItsEditsAndUnsends(t *testing.T) {
	spam := provider.Thread{ID: peer, Type: provider.ThreadOneToOne, Folder: provider.FolderSpam, PeerID: peer, PeerKind: provider.PeerPerson}
	editID := directID(200000000000001 ^ 100000000000001)
	rows := func() *table.LSTable {
		gone := lsMessage("mid.002", 200000000000001, 1002, "")
		gone.IsUnsent = true
		return &table.LSTable{
			LSInsertMessage: []*table.LSInsertMessage{lsMessage("mid.003", 200000000000001, 1003, "after the move"), gone},
			LSDeleteMessage: []*table.LSDeleteMessage{{ThreadKey: 200000000000001, MessageId: "mid.004"}},
			LSEditMessage:   []*table.LSEditMessage{{MessageID: editID, Text: "edited words"}},
		}
	}
	for _, marked := range []bool{true, false} {
		want := map[bool][3]int{true: {1, 2, 0}, false: {0, 0, 0}}[marked]

		p, v := testProvider(t)
		got := collect(t, p, true)
		p.threads[peer] = spam
		if marked {
			v.rows[provider.TookRow(peer)] = []byte("1")
		}
		run(t, p, rows())
		if e, u, m := tally(got()); [3]int{e, u, m} != want || count(v, "after the move") != 0 {
			t.Fatalf("lightspeed, marked %v: %d edits, %d unsends, %d messages", marked, e, u, m)
		}

		q, w := testProvider(t)
		gotE := collect(t, q, true)
		enc := spam
		enc.Type, enc.Encrypted = provider.ThreadEncryptedOverWAOneToOne, true
		q.threads[peer] = enc
		if marked {
			w.rows[provider.TookRow(peer)] = []byte("1")
		}
		for _, m := range []*events.FBMessage{fb("e2", edit("e1", "edited words")), fb("e3", revoke("e1")), fb("e4", text("after the move"))} {
			if !q.handleE2EE(m) {
				t.Fatal("not handled")
			}
		}
		wantE := map[bool][3]int{true: {1, 1, 0}, false: {0, 0, 0}}[marked]
		if e, u, m := tally(gotE()); [3]int{e, u, m} != wantE || count(w, "after the move") != 0 {
			t.Fatalf("encrypted, marked %v: %d edits, %d unsends, %d messages", marked, e, u, m)
		}

		r, x := testProvider(t)
		gotI := collect(t, r, true)
		if marked {
			x.rows[provider.TookRow(peer)] = []byte("1")
		}
		r.handleMeta(context.Background(), rows())
		if count(x, "after the move") != 1 {
			t.Fatal("not waiting for its chat")
		}
		run(t, r, inbox(table.ONE_TO_ONE, "spam", table.MALE_SINGULAR, 0))
		if e, u, m := tally(gotI()); [3]int{e, u, m} != want || count(x, "after the move") != 0 || rowsWith(x, intakePrefix) != 0 {
			t.Fatalf("intake, marked %v: %d edits, %d unsends, %d messages, %d rows", marked, e, u, m, rowsWith(x, intakePrefix))
		}
	}
}
