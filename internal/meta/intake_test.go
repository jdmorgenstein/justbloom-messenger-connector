package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/methods"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
	"go.mau.fi/whatsmeow"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waMsgTransport"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/store"
)

// reopen is a new process over what the vault holds.
func reopen(t *testing.T, v *memVault) *Provider {
	t.Helper()
	p, _ := testProvider(t)
	p.vault = v
	v.mu.Lock()
	rows := map[string][]byte{}
	for k, val := range v.rows {
		rows[k] = append([]byte(nil), val...)
	}
	v.mu.Unlock()
	p.loadIntake(rows)
	p.loadGaps(rows)
	_, p.refusedKept = rows[refusedRow]
	p.refused = p.refusedKept
	p.store = store.New(rows, v)
	for k, val := range rows {
		if strings.HasPrefix(k, asidePrefix) {
			p.asides[k] = val
		}
	}
	return p
}

// 300 messages wait for their chat across a stop; when it is known every one is handed over, in order, and its row
// goes only after the session committed it.
func TestWhatWaitsSurvivesAStopAndIsHandedOverInOrder(t *testing.T) {
	p, v := testProvider(t)
	for i := 1; i <= 300; i++ {
		p.handleMeta(context.Background(), unknownChat(i, "waits"))
	}
	p.end() // stopped
	q := reopen(t, v)
	if q.Waiting().Count != 300 || q.Waiting().Since.IsZero() {
		t.Fatalf("%+v", q.Waiting())
	}
	var mu sync.Mutex
	var order []string
	refuse := 3
	go func() {
		for ev := range q.events {
			mu.Lock()
			ok := true
			if ev.Kind == provider.EventMessage {
				if refuse > 0 { // the session cannot commit it: it must come again, before the others
					refuse--
					ok = false
				} else {
					order = append(order, ev.Message.ID)
				}
			}
			if count(v, "waits") < 300-len(order) {
				t.Errorf("a row went before its message was committed")
			}
			mu.Unlock()
			ev.Ack(ok)
		}
	}()
	run(t, q, inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	for i := 0; i < 200 && count(v, "waits") > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 300 || count(v, "waits") != 0 || q.Waiting().Count != 0 {
		t.Fatalf("%d handed over, %d left", len(order), count(v, "waits"))
	}
	for i, id := range order {
		if id != fmt.Sprintf("mid.%03d", i+1) {
			t.Fatalf("%d is %s", i, id)
		}
	}
}

// Criterion 13 with the intake: nothing of a chat that is known to be none of ours is ever in the vault, and what
// waited for a chat that turns out to be a group goes.
func TestTheVaultHoldsNothingOfOtherChats(t *testing.T) {
	for name, tbl := range map[string]*table.LSTable{"group": inbox(table.GROUP_THREAD, "inbox", table.MALE_SINGULAR, 0), "page": inbox(table.ONE_TO_ONE, "inbox", table.NEUTER_SINGULAR, 3), "spam": inbox(table.ONE_TO_ONE, "spam", table.MALE_SINGULAR, 0)} {
		p, v := testProvider(t)
		p.handleMeta(context.Background(), tbl)
		p.handleMeta(context.Background(), unknownChat(1, "not ours"))
		if count(v, "not ours") != 0 {
			t.Fatalf("%s: in the vault", name)
		}
		q, w := testProvider(t)
		collect(t, q, true) // the session's filter drops it, and that is committed
		q.handleMeta(context.Background(), unknownChat(1, "not ours"))
		if count(w, "not ours") != 1 {
			t.Fatal("not kept while the chat was unknown")
		}
		run(t, q, tbl)
		for i := 0; i < 100 && count(w, "not ours") > 0; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if count(w, "not ours") != 0 {
			t.Fatalf("%s: still in the vault once it is known", name)
		}
	}
}

// At the bound nothing more is taken and nothing is acknowledged; what is there stays, and room lets it go on.
func TestTheIntakeBound(t *testing.T) {
	p, v := testProvider(t)
	p.intakeLimit = 600
	lightspeedThread(p, false)
	p.threads["300"] = provider.Thread{ID: "300", Type: provider.ThreadOneToOne, PeerKind: provider.PeerUnknown}
	taken := 0
	for !p.Waiting().Full {
		tbl := &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{{ThreadKey: 300, MessageId: fmt.Sprintf("mid.%d", taken), SenderId: 300, TimestampMs: 1, Text: "bounded"}}}
		p.handleMeta(context.Background(), tbl)
		taken++
	}
	returned := make(chan struct{})
	go func() {
		p.handleMeta(context.Background(), &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{{ThreadKey: 300, MessageId: "mid.over", SenderId: 300, TimestampMs: 1, Text: "bounded"}}})
		close(returned)
	}()
	if p.keepE2EE(context.Background(), "300", provider.Event{Kind: provider.EventMessage, Message: &provider.Message{ThreadID: "300", ID: "e2ee"}}) {
		t.Fatal("an encrypted message was taken past the bound")
	}
	select {
	case <-returned:
		t.Fatal("acknowledged past the bound")
	case <-time.After(150 * time.Millisecond):
	}
	if count(v, "bounded") != taken {
		t.Fatalf("%d of %d kept", count(v, "bounded"), taken)
	}
	collect(t, p, true)
	go p.intakeLoop(p.alive())
	p.mu.Lock()
	th := p.threads["300"]
	th.PeerKind = provider.PeerPerson
	p.threads["300"] = th
	p.notify()
	p.mu.Unlock()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("did not go on when there was room")
	}
}

// A message that breaks the reader is kept as Meta sent it, counted, and read after a fix; the ones around it are not touched.
func TestAMessageThatBreaksTheReaderIsSetAside(t *testing.T) {
	p, v := testProvider(t)
	lightspeedThread(p, true)
	p.breaks = func(id string) {
		if strings.Contains(id, "bad") {
			panic("broken")
		}
	}
	collect(t, p, true)
	v.fail = true
	if p.handleE2EE(fb("bad1", text("kept words"))) {
		t.Fatal("acknowledged although it is in no vault")
	}
	v.fail = false
	app := fb("bad1", text("kept words"))
	app.FBApplication = appOf(t, "kept words")
	if !p.handleE2EE(app) {
		t.Fatal("a message that is set aside can be acknowledged")
	}
	tbl := unknownChat(1, "good words")
	tbl.LSInsertMessage = append(tbl.LSInsertMessage, lsMessage("mid.bad", 200000000000001, 5, "kept line"))
	p.handleMeta(context.Background(), tbl)
	asides := 0
	for k := range v.rows {
		if strings.HasPrefix(k, "s:aside:") {
			asides++
		}
	}
	if asides != 2 || count(v, "good words") != 1 {
		t.Fatalf("%d set aside, %d good", asides, count(v, "good words"))
	}
	// After the fix, on the next start.
	q := reopen(t, v)
	lightspeedThread(q, true)
	q.redeliver(context.Background(), q.asides)
	var texts []string
	for _, h := range q.intake {
		for _, ev := range h.row.Events {
			texts = append(texts, ev.Message.Content.Text)
		}
	}
	got := strings.Join(texts, "|")
	if !strings.Contains(got, "kept words") || !strings.Contains(got, "kept line") {
		t.Fatalf("%q", got)
	}
	for k := range v.rows {
		if strings.HasPrefix(k, "s:aside:") {
			t.Fatal("read, and still set aside")
		}
	}
}

// whatsmeow acknowledges and drops what it decrypted but cannot decode. Only a direct chat's is set aside,
// with its chat (criterion 13, N7), and the plaintext names no chat: nothing of it is kept. A group's (its
// transport carries a sender key) is dropped as the group's messages are; any other is counted as lost.
func TestWhatWhatsmeowCannotDecodeIsKeptNowhere(t *testing.T) {
	good, _ := proto.Marshal(&waMsgTransport.MessageTransport{Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: application(t, text("hi")), Version: proto.Int32(2)}}})
	keys, _ := proto.Marshal(&waMsgTransport.MessageTransport{})
	newer, _ := proto.Marshal(&waMsgTransport.MessageTransport{Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: []byte{1}, Version: proto.Int32(9)}}})
	skdm := &waMsgTransport.MessageTransport_Protocol{Ancillary: &waMsgTransport.MessageTransport_Protocol_Ancillary{Skdm: &waMsgTransport.MessageTransport_Protocol_Ancillary_SenderKeyDistributionMessage{GroupID: proto.String("group"), AxolotlSenderKeyDistributionMessage: []byte{1}}}}
	group, _ := proto.Marshal(&waMsgTransport.MessageTransport{Protocol: skdm, Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: []byte("group words"), Version: proto.Int32(9)}}})
	groupGood, _ := proto.Marshal(&waMsgTransport.MessageTransport{Protocol: skdm, Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: application(t, text("group words")), Version: proto.Int32(2)}}})
	for name, c := range map[string]struct {
		in   []byte
		lost bool
	}{"a message": {good, false}, "keys only": {keys, false}, "a newer version": {newer, true}, "garbage": {[]byte{0xff, 0xff, 0xff}, true}, "a group's": {group, false}, "a group's that decodes": {groupGood, false}} {
		p, _ := testProvider(t)
		got := collect(t, p, true)
		if _, _, aside := p.unreadable(c.in); aside {
			t.Fatalf("%s: set aside with no chat", name)
		}
		lost := 0
		for i := 0; i < 20 && lost == 0; i++ {
			time.Sleep(5 * time.Millisecond)
			for _, e := range got() {
				if e.Kind == provider.EventLost {
					lost++
				}
			}
		}
		if c.lost != (lost == 1) {
			t.Fatalf("%s: %d counted lost", name, lost)
		}
	}
}

// An edited message's own id holds its chat.
func TestAnEditFindsItsChatByTheMessageID(t *testing.T) {
	p, v := testProvider(t)
	lightspeedThread(p, false)
	got := collect(t, p, true)
	// mid.$c + (our id XOR hers, time, transaction), as methods.MetaMessageID writes it.
	id := directID(100000000000001 ^ 200000000000001)
	run(t, p, &table.LSTable{LSEditMessage: []*table.LSEditMessage{{MessageID: id, Text: "new words"}}})
	for _, e := range got() {
		if e.Kind == provider.EventEdit && e.Edit.ThreadID == peer && e.Edit.Text == "new words" {
			return
		}
	}
	t.Fatalf("%+v, %d rows", got(), len(v.rows))
}

// A gap is asked for until it is filled, page by page, across a stop, and then forgotten.
func TestAGapIsFilledAcrossAStop(t *testing.T) {
	p, v := testProvider(t)
	p.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 8000, MinMessageId: "mid.8", HasMoreBefore: true}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.8", SenderId: 200000000000001, TimestampMs: 8000, Text: "eight"}}
	p.handleMeta(context.Background(), tbl)
	p.end()
	q := reopen(t, v)
	q.Resume(map[string]time.Time{peer: time.UnixMilli(9000)}) // newer ones were delivered meanwhile
	got := collect(t, q, true)
	var mu sync.Mutex
	var refs []string
	q.tasks = &fakeTasks{answer: func(x socket.Task) (*table.LSTable, error) {
		f := x.(*socket.FetchMessagesTask)
		mu.Lock()
		defer mu.Unlock()
		refs = append(refs, f.ReferenceMessageId)
		switch len(refs) {
		case 1:
			return nil, errors.New("no answer")
		case 2:
			return &table.LSTable{LSInsertNewMessageRange: []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 7000, MinMessageId: "mid.7", HasMoreBefore: true}}, LSUpsertMessage: []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.7", SenderId: 200000000000001, TimestampMs: 7000, Text: "seven"}}}, nil
		}
		return &table.LSTable{LSInsertNewMessageRange: []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 4000, MinMessageId: "mid.4", HasMoreBefore: true}}, LSUpsertMessage: []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.6", SenderId: 200000000000001, TimestampMs: 6000, Text: "six"}, {ThreadKey: 200000000000001, MessageId: "mid.4", SenderId: 200000000000001, TimestampMs: 4000, Text: "four"}}}, nil
	}}
	lightspeedThread(q, false)
	if q.Waiting().Count < 1 {
		t.Fatal("an open gap is not counted")
	}
	go q.intakeLoop(q.alive())
	go q.gapLoop(q.alive())
	for i := 0; i < 300 && count(v, "until") > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	for i := 0; i < 100 && q.Waiting().Count > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(refs, ",") != "mid.8,mid.8,mid.7" {
		t.Fatalf("%v", refs)
	}
	live := map[string]bool{}
	for _, e := range got() {
		if e.Kind == provider.EventMessage {
			live[e.Message.ID] = true
		}
	}
	if !live["mid.7"] || !live["mid.6"] || live["mid.4"] {
		t.Fatalf("%v", live)
	}
}

func TestOnlyAnEndIsTheEndOfADownload(t *testing.T) {
	for _, err := range []error{errors.New("connection reset"), context.DeadlineExceeded, whatsmeow.DownloadHTTPError{Response: response(500)}} {
		if !errors.Is(mediaError(err), provider.ErrUnreachable) {
			t.Fatalf("%v", err)
		}
	}
	// A 429 is the same stop as on every other call: a limit, not a retry.
	for _, err := range []error{whatsmeow.DownloadHTTPError{Response: response(429)}, fmt.Errorf("download: %w", whatsmeow.DownloadHTTPError{Response: response(429)})} {
		got := mediaError(err)
		if code, ok := provider.LoginErrorCodeOf(got); !ok || code != provider.ErrCodeRateLimited || errors.Is(got, provider.ErrUnreachable) {
			t.Fatalf("%v: %v", err, got)
		}
	}
	for _, err := range []error{whatsmeow.ErrMediaDownloadFailedWith404, whatsmeow.DownloadHTTPError{Response: response(410)}, fmt.Errorf("x: %w", whatsmeow.ErrInvalidMediaHMAC), whatsmeow.ErrNoURLPresent} {
		if !errors.Is(mediaError(err), provider.ErrMediaUnavailable) {
			t.Fatalf("%v", err)
		}
	}
}

// With an older event of the chat still waiting, a new one goes behind it although the chat is known by now.
func TestANewEncryptedMessageDoesNotOvertake(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	if !p.handleE2EE(fb("1", text("first"))) {
		t.Fatal("refused")
	}
	p.apply(inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)) // known; the loop has not run yet
	if !p.handleE2EE(fb("2", text("second"))) || len(got()) != 0 {
		t.Fatal("overtook the one that waits")
	}
	run(t, p, &table.LSTable{})
	var order []string
	for _, e := range got() {
		if e.Kind == provider.EventMessage {
			order = append(order, e.Message.ID)
		}
	}
	if strings.Join(order, ",") != "1,2" {
		t.Fatalf("%v", order)
	}
}

// An encrypted message of a chat that is known to be none of ours reaches neither the vault nor the session.
func TestAnEncryptedChatThatIsNotOursIsDropped(t *testing.T) {
	p, v := testProvider(t)
	got := collect(t, p, true)
	p.threads[peer] = provider.Thread{ID: peer, Type: provider.ThreadEncryptedOverWAOneToOne, Folder: provider.FolderSpam, PeerID: peer, PeerKind: provider.PeerPerson, Encrypted: true}
	if !p.handleE2EE(fb("1", text("spam"))) || len(got()) != 0 || len(v.rows) != 0 {
		t.Fatalf("%d events, %d rows", len(got()), len(v.rows))
	}
}

// T120 step 2: an edit in a group chat is dropped: not passed on, and not set aside with its text (criterion 13).
func TestAnEditInAGroupIsDropped(t *testing.T) {
	p, v := testProvider(t)
	lightspeedThread(p, false)
	got := collect(t, p, true)
	id := (&methods.MetaMessageID{ChatType: 'g', ChatID: 300000000000001, Time: time.UnixMilli(1764400000000), TxnID: 5}).String()
	run(t, p, &table.LSTable{LSEditMessage: []*table.LSEditMessage{{MessageID: id, Text: "group words"}}})
	for _, e := range got() {
		if e.Kind == provider.EventEdit {
			t.Fatalf("a group edit was passed on: %+v", e)
		}
	}
	if count(v, id) != 0 || count(v, "group words") != 0 {
		t.Fatal("a group edit was kept")
	}
}

// "A message that can now be read", from a set-aside row (T120 edge cases 18): the row goes only after
// the message is kept, and it comes as one message with its text, never as an unsend first.
func TestASetAsideMessageThatCanNowBeReadGoesOnlyAfterItIsKept(t *testing.T) {
	p, v := testProvider(t)
	lightspeedThread(p, true)
	p.breaks = func(id string) {
		if strings.Contains(id, "bad") {
			panic("broken")
		}
	}
	collect(t, p, true)
	app := fb("bad1", text("kept words"))
	app.FBApplication = appOf(t, "kept words")
	if !p.handleE2EE(app) {
		t.Fatal("not set aside")
	}
	asides := func() (n int) {
		for k := range v.rows {
			if strings.HasPrefix(k, "s:aside:") {
				n++
			}
		}
		return n
	}
	if asides() != 1 {
		t.Fatalf("%d set aside", asides())
	}
	q := reopen(t, v)
	lightspeedThread(q, true)
	// The vault refuses the message (a delete alone would land): the row stays, and nothing was handed on.
	v.failPuts = true
	q.redeliver(context.Background(), q.asides)
	v.failPuts = false
	if asides() != 1 || len(q.intake) != 0 || count(v, "kept words") != 0 {
		t.Fatalf("%d set aside, %d handed on, %d kept", asides(), len(q.intake), count(v, "kept words"))
	}
	q.redeliver(context.Background(), q.asides)
	if asides() != 0 {
		t.Fatal("kept, and still set aside")
	}
	var kinds []string
	for _, h := range q.intake {
		for _, ev := range h.row.Events {
			k := string(ev.Kind)
			if ev.Message != nil {
				k += ":" + ev.Message.Content.Text
			}
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 || kinds[0] != "message:kept words" {
		t.Fatalf("%v", kinds)
	}
}
