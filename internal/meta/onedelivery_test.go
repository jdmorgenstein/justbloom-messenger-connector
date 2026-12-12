package meta

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 5 (edge cases 17): what a page brings goes as several chats in one delivery, nothing left out.

// pageOfChats is a reading-on answer for chats first..first+n-1, two messages each before their cursor.
func pageOfChats(first, n int64) *table.LSTable {
	tbl := &table.LSTable{}
	for k := first; k < first+n; k++ {
		tbl.LSInsertNewMessageRange = append(tbl.LSInsertNewMessageRange, &table.LSInsertNewMessageRange{ThreadKey: k, MinTimestampMs: 1000, MinMessageId: fmt.Sprintf("mid.%d.1", k), HasMoreBefore: true})
		for i := int64(1); i <= 2; i++ {
			tbl.LSUpsertMessage = append(tbl.LSUpsertMessage, &table.LSUpsertMessage{ThreadKey: k, MessageId: fmt.Sprintf("mid.%d.%d", k, i), SenderId: k, TimestampMs: 1000 * i, Text: "x"})
		}
	}
	return tbl
}

func chatsWithCursors(p *Provider, first, n int64) {
	cursors := map[string]time.Time{}
	for k := first; k < first+n; k++ {
		id := idOf(k)
		p.threads[id] = provider.Thread{ID: id, Type: provider.ThreadOneToOne, Folder: provider.FolderInbox, PeerID: id, PeerKind: provider.PeerPerson}
		cursors[id] = time.UnixMilli(5000)
	}
	p.Resume(cursors)
}

func TestWhatThreePagesBringGoesInOneDelivery(t *testing.T) {
	p, v := testProvider(t)
	const first, chats = 200000000000001, 15
	chatsWithCursors(p, first, chats)
	for page := int64(0); page < 3; page++ {
		if !p.take(context.Background(), pageOfChats(first+page*5, 5)) {
			t.Fatal("not taken")
		}
	}
	got := collect(t, p, true)
	go p.intakeLoop(p.alive())
	deadline := time.Now().Add(5 * time.Second)
	for count(v, "x") > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	pages, threads, msgs := 0, map[string]bool{}, map[string]string{}
	for _, ev := range got() {
		switch ev.Kind {
		case provider.EventThread:
			threads[ev.Thread.ID] = true
		case provider.EventHistoryPage:
			pages++
			for _, m := range ev.Page.Messages {
				if !threads[m.ThreadID] {
					t.Fatalf("%s came before its chat", m.ThreadID)
				}
				msgs[m.ID] = m.ThreadID
			}
		}
	}
	t.Logf("15 chats on three pages: %d deliveries of history (one a chat before)", pages)
	if pages != 1 || len(threads) != chats || len(msgs) != 2*chats {
		t.Fatalf("%d pages, %d chats, %d messages", pages, len(threads), len(msgs))
	}
	if count(v, "x") != 0 {
		t.Fatal("a row is still in the vault")
	}
}
