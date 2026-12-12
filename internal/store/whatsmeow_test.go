package store

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/session"
	"go.mau.fi/whatsmeow"
	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	"go.mau.fi/whatsmeow/proto/waMsgTransport"
	wastore "go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
	"google.golang.org/protobuf/proto"
)

// said collects whatsmeow's log. With no socket it says what it would have
// sent: every acknowledgement and receipt it tries is one line.
type said struct {
	mu    sync.Mutex
	lines []string
}

func (s *said) put(msg string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(msg, args...))
}
func (s *said) Warnf(m string, a ...any)  { s.put(m, a...) }
func (s *said) Errorf(m string, a ...any) { s.put(m, a...) }
func (s *said) Infof(string, ...any)      {}
func (s *said) Debugf(string, ...any)     {}
func (s *said) Sub(string) waLog.Logger   { return s }

// acks are the acknowledgements and receipts it tried for one message.
func (s *said) acks(id string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lines {
		if strings.HasPrefix(l, "Failed to send acknowledgement") && strings.Contains(l, id) || strings.HasPrefix(l, "Failed to send receipt for "+id) {
			n++
		}
	}
	return
}

type phone struct {
	cli    *whatsmeow.Client
	out    *said
	vault  *vault
	store  *Store
	cipher *session.Cipher
	got    []any
	answer func(any) bool
}

// newPhone is the connector's end as production sets it up, and the other person's libsignal session to it.
func newPhone(t *testing.T) *phone {
	t.Helper()
	ctx := context.Background()
	p := &phone{out: &said{}, vault: newVault(), answer: func(any) bool { return true }}
	p.store = New(nil, p.vault)
	dev := p.store.NewDevice()
	dev.ID = &types.JID{User: "100000000000001", Device: 1, Server: types.MessengerServer}
	if err := dev.Save(ctx); err != nil {
		t.Fatal(err)
	}
	b := New(nil, nopCommitter{})
	devB := b.NewDevice()
	builder := session.NewBuilderFromSignal(devB, protocol.NewSignalAddress("100000000000001", 1), wastore.SignalProtobufSerializer)
	if err := builder.ProcessBundle(ctx, bundleOf(t, ctx, p.store, dev)); err != nil {
		t.Fatal(err)
	}
	p.cipher = session.NewCipher(builder, protocol.NewSignalAddress("100000000000001", 1))
	p.cli = whatsmeow.NewClient(dev, p.out)
	p.cli.SynchronousAck, p.cli.EnableDecryptedEventBuffer = true, true
	p.cli.AddEventHandlerWithSuccessStatus(func(evt any) bool {
		p.got = append(p.got, evt)
		return p.answer(evt)
	})
	return p
}

func transport(t *testing.T, text string) []byte {
	t.Helper()
	consumer, _ := proto.Marshal(&waConsumerApplication.ConsumerApplication{Payload: &waConsumerApplication.ConsumerApplication_Payload{Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{Content: &waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_MessageText{MessageText: &waCommon.MessageText{Text: proto.String(text)}}}}}})
	app, _ := proto.Marshal(&waMsgApplication.MessageApplication{Payload: &waMsgApplication.MessageApplication_Payload{Content: &waMsgApplication.MessageApplication_Payload_SubProtocol{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload_ConsumerMessage{ConsumerMessage: &waCommon.SubProtocol{Payload: consumer, Version: proto.Int32(whatsmeow.FBConsumerMessageVersion)}}}}}})
	out, err := proto.Marshal(&waMsgTransport.MessageTransport{Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: app, Version: proto.Int32(waMsgTransport.FBMessageApplicationVersion)}}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// send has whatsmeow handle one incoming stanza; the node can be handled again, as Meta resends it.
func (p *phone) send(t *testing.T, id string, plaintext []byte) (again func()) {
	t.Helper()
	ct, err := p.cipher.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatal(err)
	}
	kind := "msg"
	if ct.Type() == protocol.PREKEY_TYPE {
		kind = "pkmsg"
	}
	from := types.JID{User: "200000000000001", Device: 1, Server: types.MessengerServer}
	node := &waBinary.Node{Tag: "message", Attrs: waBinary.Attrs{"id": id, "from": from}, Content: []waBinary.Node{{Tag: "enc", Attrs: waBinary.Attrs{"v": "3", "type": kind}, Content: ct.Serialize()}}}
	info := &types.MessageInfo{MessageSource: types.MessageSource{Chat: from.ToNonAD(), Sender: from}, ID: id, Timestamp: time.Now()}
	handle := func() { p.cli.DangerousInternals().DecryptMessages(context.Background(), info, node) }
	handle()
	return handle
}

// Edge cases 6.2 and T65 C2, with whatsmeow itself: when the vault does not
// take a decryption, nothing is acknowledged and nothing is reported as
// unreadable. (At f84290d4 whatsmeow took the error for a bad message, reported
// it as undecryptable and acknowledged it.)
func TestAFailedVaultCommitIsNeverAcknowledged(t *testing.T) {
	p := newPhone(t)
	p.send(t, "3EB0.first", transport(t, "first"))
	if len(p.got) != 1 || p.out.acks("3EB0.first") != 1 {
		t.Fatalf("the first message: %d events, %v", len(p.got), p.out.lines)
	}
	p.vault.failNext = true
	again := p.send(t, "3EB0.second", transport(t, "second"))
	if len(p.got) != 1 || p.out.acks("3EB0.second") != 0 {
		t.Fatalf("after a failed commit: %d events, %v", len(p.got), p.out.lines)
	}
	again() // Meta sends it again
	if len(p.got) != 2 || p.out.acks("3EB0.second") != 1 {
		t.Fatalf("the resend: %d events, %v", len(p.got), p.out.lines)
	}
	if m, ok := p.got[1].(*events.FBMessage); !ok || m.Message.(*waConsumerApplication.ConsumerApplication).GetPayload().GetContent().GetMessageText().GetText() != "second" {
		t.Fatalf("%T", p.got[1])
	}
	// The handler's own "not committed" is the same: no receipt, and the resend comes from the buffer.
	p.answer = func(any) bool { return false }
	again = p.send(t, "3EB0.third", transport(t, "third"))
	if p.out.acks("3EB0.third") != 0 {
		t.Fatal("acknowledged although the handler refused")
	}
	p.answer = func(any) bool { return true }
	again()
	if p.out.acks("3EB0.third") != 1 {
		t.Fatalf("%v", p.out.lines)
	}
}
