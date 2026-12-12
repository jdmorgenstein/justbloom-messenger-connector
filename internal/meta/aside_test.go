package meta

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupCommon"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupMessage"
	"google.golang.org/protobuf/proto"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// At the bound of what is set aside nothing is dropped: nothing is committed and the caller fails, so Meta sends it again.
func TestASetAsideRowWaitsAtTheBound(t *testing.T) {
	p, v := testProvider(t)
	v.full = true
	if p.setAside(context.Background(), "lightspeed", "1", "mid.1", []byte("x")) || len(v.rows) != 0 {
		t.Fatalf("set aside past the bound: %v", v.rows)
	}
	v.full = false
	if !p.setAside(context.Background(), "lightspeed", "1", "mid.1", []byte("x")) || v.rows[asidePrefix+"lightspeed:1:mid.1"] == nil {
		t.Fatalf("not set aside with room: %v", v.rows)
	}
}

// Edge cases 224: a backup message that opens but cannot be decoded stays a line meanwhile, is set aside as
// malformed with its chat, and becomes the message once a later version reads it.
func TestABackupMessageThatCannotBeDecodedIsSetAsideAndReadAgain(t *testing.T) {
	e := epoch("e1", "7")
	at := int64(1764400000000)
	bad := &waArmadilloBackupMessage.BackupMessage{Metadata: &waArmadilloBackupCommon.Metadata{SenderID: proto.String(peer), MessageID: proto.String("108"), TimestampMS: proto.Int64(at)},
		Payload: &waArmadilloBackupMessage.BackupMessage_EncryptedTransportMessage{EncryptedTransportMessage: []byte{0xff, 0xff}}}
	page := func(p *Provider) (provider.HistoryPage, error) {
		withDevice(p, &fakeArchive{pages: []*securehistory.MessageRange{pageOf(true, 1764300000000,
			&securehistory.ArchiveMessage{ID: "101", Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, "", record(t, "101", peer, at, text("Hello")), at)}},
			&securehistory.ArchiveMessage{ID: "108", Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, "", bad, at)}},
		)}}, e)
		return p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100})
	}

	p, v := testProvider(t)
	v.full = true
	if _, err := page(p); err == nil {
		t.Fatal("a page whose unreadable message has no room was taken")
	}
	v.full = false
	got, err := page(p)
	if err != nil || len(got.Messages) != 2 || !got.Messages[1].Undecryptable || got.Messages[1].ID != "108" || got.Messages[1].SentAt.UnixMilli() != at {
		t.Fatalf("%+v %v", got, err)
	}
	name := asidePrefix + "backup:" + peer + ":108"
	var a aside
	if json.Unmarshal(v.rows[name], &a) != nil || a.Reason != "malformed" || a.Thread != peer {
		t.Fatalf("not set aside: %v", v.rows)
	}
	if _, ok := p.reread(a); ok {
		t.Fatal("read although it still cannot be decoded")
	}

	// A later version reads it: the same record, now decodable, comes out as the message of its chat.
	var body backupBody
	if json.Unmarshal(a.Body, &body) != nil {
		t.Fatalf("%s", a.Body)
	}
	body.Parent, _ = proto.Marshal(record(t, "108", peer, at, text("Readable now")))
	a.Body, _ = json.Marshal(body)
	events, ok := p.reread(a)
	if !ok || len(events) != 1 || events[0].thread != peer || events[0].ev.Kind != provider.EventMessage {
		t.Fatalf("%v %+v", ok, events)
	}
	if m := events[0].ev.Message; m.ID != "108" || m.ThreadID != peer || m.Content.Text != "Readable now" || m.Undecryptable || !strings.HasPrefix(peer, m.ThreadID) {
		t.Fatalf("%+v", m)
	}
}
