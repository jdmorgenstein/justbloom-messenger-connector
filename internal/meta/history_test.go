package meta

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/whatsmeow/proto/waArmadilloBackupMessage"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func withDevice(p *Provider, arc archive, epochs ...securehistory.Epoch) {
	d := &securehistory.Device{ID: "device", BackupID: "backup", MailboxRootKey: []byte("k"), OCMFClientState: []byte("s"), Epochs: map[string]securehistory.Epoch{}}
	for _, e := range epochs {
		d.Epochs[e.ID] = e
	}
	p.saved.HistoryDevice, p.archive = d, arc
}

// Criterion 14: pages of the backup, encrypted here for every version the library opens, come out as messages.
func TestBackupPagesAreDecryptedAndMapped(t *testing.T) {
	for _, version := range []string{"", "UNKNOWN", "ENCRYPTION_KDF_WITH_VERSION", "ENCRYPTION_KDF_WITH_NULL_SALT", "ENCRYPTION_KDF_WITH_NULL_SALT_DF_CANARY"} {
		p, _ := testProvider(t)
		e := epoch("e1", "7")
		at := int64(1764400000000)
		arch := func(id, sender, s string, sup ...*securehistory.ArchiveProtobuf) *securehistory.ArchiveMessage {
			return &securehistory.ArchiveMessage{ID: id, Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, version, record(t, id, sender, at, text(s)), at), Supplementals: sup}}
		}
		voice := &securehistory.ArchiveMessage{ID: "103", Attachments: []securehistory.ArchiveAttachment{{URL: "/backup/copy", ObjectID: "obj"}}, Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, version, record(t, "103", peer, at, voiceMessage(t, "obj", "/expired", "audio/mp4")), at)}}
		hidden := arch("104", peer, "hidden")
		hidden.Protobufs.Tags = []string{"EB_VISIBILITY_METADATA"}
		broken := arch("105", peer, "broken")
		broken.Protobufs.Message.Encrypted[40] ^= 1
		arc := &fakeArchive{pages: []*securehistory.MessageRange{pageOf(true, 1764300000000,
			arch("101", peer, "Hello"),
			arch("102", me, "first words", supplement(t, e, peer, "k1", record(t, "901", me, at+5, edit("102", "older edit")), at+5), supplement(t, e, peer, "k2", record(t, "902", me, at+9, edit("102", "final words")), at+9),
				supplement(t, e, peer, "k3", record(t, "903", peer, at+20, edit("102", "someone else's edit")), at+20)),
			voice, hidden, broken,
			arch("106", peer, "unsent", supplement(t, e, peer, "k4", record(t, "904", peer, at+5, revoke("106")), at+5)),
			&securehistory.ArchiveMessage{ID: "107", Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, version, &waArmadilloBackupMessage.BackupMessage{Payload: &waArmadilloBackupMessage.BackupMessage_EncryptedTransportEvent{}}, at)}},
		)}}
		withDevice(p, arc, e)
		page, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 500})
		if err != nil {
			t.Fatalf("%q: %v", version, err)
		}
		if len(page.Unsent) != 1 || page.Unsent[0] != "106" {
			t.Fatalf("%q: the backup's unsend is not passed on, so it could come back: %v", version, page.Unsent)
		}
		if page.Done || page.Before != "1764300000000" || !strings.HasSuffix(arc.calls[0], " 100") || !strings.HasPrefix(arc.calls[0], peer+" true ") {
			t.Fatalf("%q: %+v %v", version, page, arc.calls)
		}
		got := map[string]provider.Message{}
		for _, m := range page.Messages {
			got[m.ID] = m
		}
		if len(got) != 4 {
			t.Fatalf("%q: %d messages: %v", version, len(got), page.Messages)
		}
		if m := got["101"]; m.Content.Text != "Hello" || m.FromSelf || m.SentAt.UnixMilli() != at {
			t.Fatalf("%q: %+v", version, m)
		}
		if m := got["102"]; m.Content.Text != "final words" || !m.FromSelf {
			t.Fatalf("%q: the latest edit by its own sender: %+v", version, m)
		}
		if m := got["105"]; !m.Undecryptable {
			t.Fatalf("%q: a record that does not open: %+v", version, m)
		}
		v := got["103"]
		if v.Content.Kind != provider.ContentVoice || v.Content.Media.MIME != "audio/mp4" || v.Content.Media.Size != 2048 {
			t.Fatalf("%q: %+v", version, v)
		}
		if media := decodeRef(t, v.Content.Media.ID); media.GetIntegral().GetDirectPath() != "/backup/copy" {
			t.Fatalf("%q: the recording is fetched from %q", version, media.GetIntegral().GetDirectPath())
		}
	}
}

func decodeRef(t *testing.T, id string) *waMediaTransport.WAMediaTransport {
	t.Helper()
	raw, err := refBytes(id)
	var m waMediaTransport.WAMediaTransport
	if err != nil || proto.Unmarshal(raw, &m) != nil {
		t.Fatal("bad reference")
	}
	return &m
}

// A page that needs an older epoch brings its edge: derived, committed, and only then used.
func TestNewBackupEpochsAreCommittedBeforeTheyAreUsed(t *testing.T) {
	newer, older := epoch("e8", "8"), epoch("e7", "7")
	at := int64(1764400000000)
	make1 := func() *securehistory.MessageRange {
		r := pageOf(false, 0, &securehistory.ArchiveMessage{ID: "1", Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, older, peer, "", record(t, "1", peer, at, text("from the older epoch")), at)}})
		r.Epochs = olderEpoch(t, newer, older)
		return r
	}
	p, v := testProvider(t)
	withDevice(p, &fakeArchive{pages: []*securehistory.MessageRange{make1()}}, newer)
	page, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100})
	if err != nil || len(page.Messages) != 1 || page.Messages[0].Content.Text != "from the older epoch" || !page.Done {
		t.Fatalf("%+v %v", page, err)
	}
	var saved login
	if json.Unmarshal(v.rows["l:login"], &saved) != nil || len(saved.HistoryDevice.Epochs) != 2 {
		t.Fatal("the new epoch is not in the vault")
	}
	p, v = testProvider(t)
	v.fail = true
	withDevice(p, &fakeArchive{pages: []*securehistory.MessageRange{make1()}}, newer)
	if _, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100}); err == nil || len(p.saved.HistoryDevice.Epochs) != 1 {
		t.Fatal("a page was used although its epoch was not committed")
	}
	// An edge whose fingerprint does not match is refused.
	p, _ = testProvider(t)
	bad := make1()
	bad.Epochs.Edges[0].ToFingerprint = "AAAA"
	withDevice(p, &fakeArchive{pages: []*securehistory.MessageRange{bad}}, newer)
	if _, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100}); err == nil {
		t.Fatal("a forged epoch was accepted")
	}
}

func TestBackupErrorsAndPaging(t *testing.T) {
	p, _ := testProvider(t)
	if _, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 1}); !errors.Is(err, provider.ErrUnreachable) {
		t.Fatalf("with no enrolled device: %v", err)
	}
	e := epoch("e1", "7")
	withDevice(p, &fakeArchive{err: errors.New("archive thread was not found")}, e)
	if _, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 1}); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	arc := &fakeArchive{pages: []*securehistory.MessageRange{pageOf(true, 500), pageOf(true, 900)}}
	withDevice(p, arc, e)
	page, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Before: "700", Count: 100})
	if err != nil || page.Before != "500" || arc.calls[0] != peer+" true 700 100" {
		t.Fatalf("%+v %v %v", page, err, arc.calls)
	}
	if _, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Before: "500", Count: 100}); err == nil {
		t.Fatal("pages that do not move back must not loop for ever")
	}
}

// 7.3: a wrong PIN carries Meta's count; an exhausted one is HistoryPINLimit; anything else is neither.
func TestPINErrors(t *testing.T) {
	n := func(v int) *int { return &v }
	if r, err := pinError(&securehistory.RecoveryError{AttemptsRemaining: n(4)}); err != nil || r.Accepted || r.TriesLeft != 4 {
		t.Fatal(r, err)
	}
	if _, err := pinError(&securehistory.RecoveryError{AttemptsRemaining: n(0)}); !errors.Is(err, &provider.LoginError{Code: provider.ErrCodeHistoryPINLimit}) {
		t.Fatal(err)
	}
	if _, err := pinError(&securehistory.RecoveryError{Code: "X"}); !errors.Is(err, provider.ErrUnreachable) {
		t.Fatal(err)
	}
}

// T120 step 5 (criterion 14): a chat's backup reading ends at the first page that reaches the history start, and
// nothing sent before it goes out (one sent at it does, one a millisecond earlier does not), readable or not.
func TestTheBackupIsReadBackToTheHistoryStartOnly(t *testing.T) {
	p, _ := testProvider(t)
	e := epoch("e1", "7")
	h := int64(1764400000000)
	arch := func(id string, at int64) *securehistory.ArchiveMessage {
		return &securehistory.ArchiveMessage{ID: id, Protobufs: &securehistory.ArchiveProtobufs{Message: sealed(t, e, peer, "", record(t, id, peer, at, text("m"+id)), at)}}
	}
	broken := arch("204", h-5)
	broken.Protobufs.Message.Encrypted[40] ^= 1
	opaque := &securehistory.ArchiveMessage{ID: "205", Protobufs: &securehistory.ArchiveProtobufs{Message: &securehistory.ArchiveProtobuf{TimestampMS: h - 2}}}
	page := func() []*securehistory.MessageRange {
		return []*securehistory.MessageRange{pageOf(true, h-10, arch("201", h+1), arch("202", h), arch("203", h-1), broken, opaque)}
	}
	// Not told yet: the page is read as before.
	withDevice(p, &fakeArchive{pages: page()}, e)
	got, err := p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100})
	if err != nil || got.Done || len(got.Messages) < 4 {
		t.Fatalf("before the history start is told: %+v %v", got, err)
	}
	p.HistoryStart(time.UnixMilli(h))
	withDevice(p, &fakeArchive{pages: page()}, e)
	got, err = p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100})
	if err != nil || !got.Done {
		t.Fatalf("a page that reaches the history start ends the reading: %+v %v", got, err)
	}
	ids := []string{}
	for _, m := range got.Messages {
		ids = append(ids, m.ID)
	}
	if strings.Join(ids, ",") != "201,202" {
		t.Fatalf("%v", ids)
	}
	// A page that does not reach it goes on.
	withDevice(p, &fakeArchive{pages: []*securehistory.MessageRange{pageOf(true, h+10, arch("206", h+20))}}, e)
	if got, err = p.History().FetchPage(context.Background(), provider.PageRequest{ThreadID: peer, Count: 100}); err != nil || got.Done || len(got.Messages) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}
