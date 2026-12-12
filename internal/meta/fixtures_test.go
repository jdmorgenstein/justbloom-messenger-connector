package meta

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupCommon"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupMessage"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	"golang.org/x/crypto/chacha20"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/methods"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/store"
)

const (
	peer = "200000000000001"
	me   = "100000000000001"
)

type memVault struct {
	mu   sync.Mutex
	rows map[string][]byte
	fail bool
	full bool // no room to set anything aside
	// failPuts refuses only commits that write: a delete alone still lands.
	failPuts bool
}

func (v *memVault) Room(int) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return !v.full
}

func (v *memVault) Commit(_ context.Context, puts map[string][]byte, dels []string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail || v.failPuts && len(puts) > 0 {
		return errors.New("vault down")
	}
	for k, val := range puts {
		v.rows[k] = append([]byte(nil), val...)
	}
	for _, k := range dels {
		delete(v.rows, k)
	}
	return nil
}

func (v *memVault) Has(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.rows[name]
	return ok
}

func testProvider(t *testing.T) (*Provider, *memVault) {
	t.Helper()
	v := &memVault{rows: map[string][]byte{}}
	life, end := context.WithCancel(context.Background())
	t.Cleanup(end)
	p := &Provider{log: zerolog.Nop(), vault: v, store: store.New(nil, v), events: make(chan provider.Event), threads: map[string]provider.Thread{}, hybrid: map[int64]int64{}, contacts: map[int64]contact{}, told: map[string]provider.Thread{}, intakeLimit: intakeBytes, asides: map[string][]byte{}, gaps: map[string]*gap{}, gapWait: time.Millisecond, inThread: map[string]string{}, cursors: map[string]time.Time{}, labels: map[provider.Method]string{}, changed: make(chan struct{}), life: life, end: end, selfID: 100000000000001}
	p.saved = &login{Platform: Mode, Cookies: &cookies.Cookies{Platform: Mode}}
	return p, v
}

// collect takes every event and answers its acknowledgement with ok.
func collect(t *testing.T, p *Provider, ok bool) func() []provider.Event {
	t.Helper()
	var mu sync.Mutex
	var got []provider.Event
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-p.events:
				mu.Lock()
				got = append(got, ev)
				mu.Unlock()
				ev.Ack(ok)
			}
		}
	}()
	return func() []provider.Event {
		mu.Lock()
		defer mu.Unlock()
		return append([]provider.Event(nil), got...)
	}
}

// ---------------------------------------------------------------- archive fixtures, encrypted here

// seal is the inverse of the library's decryptData: XChaCha-derived AES-256-GCM over a length-prefixed plaintext.
func seal(t *testing.T, key, plaintext, aad []byte) []byte {
	t.Helper()
	head := make([]byte, 28)
	_, _ = rand.Read(head)
	sub, err := chacha20.HChaCha20(key, head[:16])
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(sub)
	aead, _ := cipher.NewGCM(block)
	body := binary.BigEndian.AppendUint32(nil, uint32(len(plaintext)))
	body = append(append(body, plaintext...), make([]byte, 7)...) // padding after the length
	return append(head, aead.Seal(nil, head[16:28], body, aad)...)
}

func sealArchive(t *testing.T, e securehistory.Epoch, thread, version string, m *waArmadilloBackupMessage.BackupMessage) []byte {
	t.Helper()
	plain, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	info, salt := "message_key_in_epoch_"+string(e.AnonID), []byte(thread)
	switch version {
	case "ENCRYPTION_KDF_WITH_VERSION":
		info += "_cipher_version_2"
	case "ENCRYPTION_KDF_WITH_NULL_SALT":
		info += "_cipher_version_3_thread_" + thread
		salt = make([]byte, 10)
	case "ENCRYPTION_KDF_WITH_NULL_SALT_DF_CANARY":
		info += "_cipher_version_4_thread_" + thread
		salt = make([]byte, 10)
	}
	key, err := hkdf.Key(sha256.New, e.RootKey, salt, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	return seal(t, key, plain, []byte("message_thread_"+thread))
}

func application(t *testing.T, c *waConsumerApplication.ConsumerApplication) []byte {
	t.Helper()
	inner, err := proto.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&waMsgApplication.MessageApplication{Payload: &waMsgApplication.MessageApplication_Payload{Content: &waMsgApplication.MessageApplication_Payload_SubProtocol{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload_ConsumerMessage{ConsumerMessage: &waCommon.SubProtocol{Payload: inner, Version: proto.Int32(1)}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func content(c *waConsumerApplication.ConsumerApplication_Content) *waConsumerApplication.ConsumerApplication {
	return &waConsumerApplication.ConsumerApplication{Payload: &waConsumerApplication.ConsumerApplication_Payload{Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{Content: c}}}
}

func text(s string) *waConsumerApplication.ConsumerApplication {
	return content(&waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_MessageText{MessageText: &waCommon.MessageText{Text: proto.String(s)}}})
}

func edit(id, s string) *waConsumerApplication.ConsumerApplication {
	return content(&waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_EditMessage{EditMessage: &waConsumerApplication.ConsumerApplication_EditMessage{Key: &waCommon.MessageKey{ID: proto.String(id)}, Message: &waCommon.MessageText{Text: proto.String(s)}}}})
}

func revoke(id string) *waConsumerApplication.ConsumerApplication {
	return &waConsumerApplication.ConsumerApplication{Payload: &waConsumerApplication.ConsumerApplication_Payload{Payload: &waConsumerApplication.ConsumerApplication_Payload_ApplicationData{ApplicationData: &waConsumerApplication.ConsumerApplication_ApplicationData{ApplicationContent: &waConsumerApplication.ConsumerApplication_ApplicationData_Revoke{Revoke: &waConsumerApplication.ConsumerApplication_RevokeMessage{Key: &waCommon.MessageKey{ID: proto.String(id)}}}}}}}
}

func voiceMessage(t *testing.T, object, path, mime string) *waConsumerApplication.ConsumerApplication {
	t.Helper()
	tr := &waMediaTransport.AudioTransport{Integral: &waMediaTransport.AudioTransport_Integral{Transport: &waMediaTransport.WAMediaTransport{Integral: &waMediaTransport.WAMediaTransport_Integral{DirectPath: proto.String(path), MediaKey: []byte("key")}, Ancillary: &waMediaTransport.WAMediaTransport_Ancillary{ObjectID: proto.String(object), Mimetype: proto.String(mime), FileLength: proto.Uint64(2048)}}}}
	raw, err := proto.Marshal(tr)
	if err != nil {
		t.Fatal(err)
	}
	return content(&waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_AudioMessage{AudioMessage: &waConsumerApplication.ConsumerApplication_AudioMessage{Audio: &waCommon.SubProtocol{Payload: raw, Version: proto.Int32(1)}, PTT: proto.Bool(true)}}})
}

func record(t *testing.T, id, sender string, at int64, app *waConsumerApplication.ConsumerApplication) *waArmadilloBackupMessage.BackupMessage {
	t.Helper()
	return &waArmadilloBackupMessage.BackupMessage{Metadata: &waArmadilloBackupCommon.Metadata{SenderID: proto.String(sender), MessageID: proto.String(id), TimestampMS: proto.Int64(at)}, Payload: &waArmadilloBackupMessage.BackupMessage_EncryptedTransportMessage{EncryptedTransportMessage: application(t, app)}}
}

func sealed(t *testing.T, e securehistory.Epoch, thread, version string, m *waArmadilloBackupMessage.BackupMessage, at int64) *securehistory.ArchiveProtobuf {
	t.Helper()
	return &securehistory.ArchiveProtobuf{Encrypted: sealArchive(t, e, thread, version, m), EncryptionVersion: version, EpochID: e.ID, EpochAnonID: string(e.AnonID), TimestampMS: at}
}

// supplement seals an edit, a reaction or an unsend with its supplemental key.
func supplement(t *testing.T, e securehistory.Epoch, thread, name string, m *waArmadilloBackupMessage.BackupMessage, at int64) *securehistory.ArchiveProtobuf {
	t.Helper()
	s := sealed(t, e, thread, "", m, at)
	key, err := hkdf.Key(sha256.New, e.RootKey, make([]byte, 10), "kdf_info:mailbox_root_key_v2>supplemental_enc_key", 32)
	if err != nil {
		t.Fatal(err)
	}
	s.KeyCiphertext = seal(t, key, []byte(name), []byte("supplemental_enc_aad"))
	return s
}

func epoch(id, anon string) securehistory.Epoch {
	k := sha256.Sum256([]byte("epoch " + id))
	return securehistory.Epoch{ID: id, AnonID: []byte(anon), RootKey: k[:]}
}

// nextEpoch makes the page's edge from e back to an older epoch, with the fingerprints the library checks.
func olderEpoch(t *testing.T, e, older securehistory.Epoch) *securehistory.EpochDerivationSet {
	t.Helper()
	fp := func(k []byte) string {
		v, _ := hkdf.Key(sha256.New, k, nil, "meb/debug/fingerprint/MEBEpochRootKey", 18)
		return base64.StdEncoding.EncodeToString(v)
	}
	key, err := hkdf.Key(sha256.New, e.RootKey, nil, "epoch_data_storage_"+base64.StdEncoding.EncodeToString(e.AnonID), 32)
	if err != nil {
		t.Fatal(err)
	}
	blob := seal(t, key, []byte(base64.StdEncoding.EncodeToString(older.RootKey)), []byte("epoch_data_metadata"))
	set := &securehistory.EpochDerivationSet{Edges: make([]securehistory.EpochEdge, 1)}
	edge := &set.Edges[0]
	edge.From.ID, edge.From.AnonID = e.ID, base64.StdEncoding.EncodeToString(e.AnonID)
	edge.To.ID, edge.To.AnonID = older.ID, base64.StdEncoding.EncodeToString(older.AnonID)
	edge.FromFingerprint, edge.ToFingerprint, edge.Backward = fp(e.RootKey), fp(older.RootKey), blob
	return set
}

type fakeArchive struct {
	pages []*securehistory.MessageRange
	err   error
	calls []string
}

func (f *fakeArchive) FetchMessages(_ context.Context, d *securehistory.Device, thread string, before bool, ts int64, count int) (*securehistory.MessageRange, error) {
	f.calls = append(f.calls, fmt.Sprintf("%s %v %d %d", thread, before, ts, count))
	if f.err != nil {
		return nil, f.err
	}
	p := f.pages[0]
	f.pages = f.pages[1:]
	return p, nil
}

func pageOf(more bool, before int64, msgs ...*securehistory.ArchiveMessage) *securehistory.MessageRange {
	return &securehistory.MessageRange{BackupID: "backup", Messages: msgs, Range: &securehistory.MessageRangeInfo{HasMoreBefore: &more, HasMoreAfter: new(bool), Before: before}}
}

// ---------------------------------------------------------------- Lightspeed tasks

type fakeTasks struct {
	mu     sync.Mutex
	got    []socket.Task
	answer func(socket.Task) (*table.LSTable, error)
	notYet error
}

func (f *fakeTasks) WaitUntilCanSendMessages(context.Context, time.Duration) error { return f.notYet }

func (f *fakeTasks) ExecuteTasks(_ context.Context, tasks ...socket.Task) (*table.LSTable, error) {
	f.mu.Lock()
	f.got = append(f.got, tasks...)
	f.mu.Unlock()
	return f.answer(tasks[0])
}

func appOf(t *testing.T, s string) *waMsgApplication.MessageApplication {
	t.Helper()
	var app waMsgApplication.MessageApplication
	if err := proto.Unmarshal(application(t, text(s)), &app); err != nil {
		t.Fatal(err)
	}
	return &app
}

// directID is a direct message's id, as messagix writes it.
func directID(chat int64) string {
	return (&methods.MetaMessageID{ChatType: 'c', ChatID: chat, Time: time.UnixMilli(1764400000000), TxnID: 5}).String()
}

func response(code int) *http.Response { return &http.Response{StatusCode: code} }
