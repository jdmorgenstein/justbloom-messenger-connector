package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
)

// T65 C2, what waits for its chat. messagix acknowledges a Lightspeed frame
// after its event handler (handleMeta) returns and in no other case, so what
// the handler has not committed when it returns is acknowledged and in memory
// only. This file uses only what the adapter had at f84290d4, where every test
// in it fails.

func count(v *memVault, s string) (n int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, row := range v.rows {
		n += strings.Count(string(row), s)
	}
	return
}

func unknownChat(n int, text string) *table.LSTable {
	return &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{lsMessage(fmt.Sprintf("mid.%03d", n), 200000000000001, int64(1000+n), text)}}
}

// All of them, the 201st included, are in the vault when the handler returns: whether their chat is known or not.
func TestEveryMessageIsInTheVaultBeforeItsFrameIsAcknowledged(t *testing.T) {
	p, v := testProvider(t)
	for i := 1; i <= 300; i++ {
		p.handleMeta(context.Background(), unknownChat(i, "waits for its chat"))
		if got := count(v, "waits for its chat"); got != i {
			t.Fatalf("message %d is acknowledged with %d in the vault", i, got)
		}
	}
	p, v = testProvider(t)
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertMessage = unknownChat(1, "of a known chat").LSInsertMessage
	p.handleMeta(context.Background(), tbl)
	if count(v, "of a known chat") != 1 {
		t.Fatal("acknowledged, and only in memory")
	}
}

// While the vault takes nothing the handler does not return, so nothing is acknowledged; and a
// connection that ends meanwhile ends without an acknowledgement.
func TestTheHandlerDoesNotReturnBeforeTheCommit(t *testing.T) {
	p, v := testProvider(t)
	v.fail = true
	returned := make(chan struct{})
	go func() {
		p.handleMeta(context.Background(), unknownChat(1, "text"))
		close(returned) // messagix would write the acknowledgement here
	}()
	select {
	case <-returned:
		t.Fatal("returned with nothing in the vault")
	case <-time.After(150 * time.Millisecond):
	}
	v.mu.Lock()
	v.fail = false
	v.mu.Unlock()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("did not go on")
	}
	if count(v, `text`) == 0 {
		t.Fatal("returned with nothing in the vault")
	}
	q, w := testProvider(t)
	w.fail = true
	returned = make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		q.handleMeta(context.Background(), unknownChat(1, "text"))
		close(returned)
	}()
	time.Sleep(50 * time.Millisecond)
	q.end()
	<-ended
	select {
	case <-returned:
		t.Fatal("a closing connection acknowledged what is in no vault")
	default:
	}
}

// An edit of a message this process has not seen is not missed: a direct message's id names its chat.
func TestAnEditOfAnUnseenMessageIsKept(t *testing.T) {
	p, v := testProvider(t)
	p.handleMeta(context.Background(), &table.LSTable{LSEditMessage: []*table.LSEditMessage{{MessageID: "mid.unknown", Text: "new words"}}})
	if count(v, "mid.unknown") == 0 {
		t.Fatal("an edit nobody can place is gone without a trace")
	}
}

// What Meta has and Just Bloom does not is remembered until it was fetched: a failed request, newer messages and a stop do not make it forgotten.
func TestAGapIsNotForgotten(t *testing.T) {
	p, v := testProvider(t)
	p.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	p.tasks = &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return nil, errors.New("no answer") }}
	collect(t, p, true)
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 8000, MinMessageId: "mid.oldest", HasMoreBefore: true}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.oldest", SenderId: 200000000000001, TimestampMs: 8000, Text: "newer"}}
	p.handleMeta(context.Background(), tbl)
	time.Sleep(50 * time.Millisecond)
	if count(v, "5000") == 0 {
		t.Fatal("nothing in the vault says what is missing")
	}
}
