package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mau.fi/libsignal/ecc"
	"go.mau.fi/libsignal/keys/identity"
	"go.mau.fi/libsignal/keys/prekey"
	"go.mau.fi/libsignal/protocol"
	"go.mau.fi/libsignal/session"
	"go.mau.fi/libsignal/util/optional"
	wastore "go.mau.fi/whatsmeow/store"
)

// vault is a fake vault transport: one revision, all-or-nothing commits, a
// failure that can be armed, and a log of every commit and acknowledgement.
type vault struct {
	rows     map[string][]byte
	failNext bool
	log      []string
}

func newVault() *vault { return &vault{rows: map[string][]byte{}} }

func (v *vault) Commit(_ context.Context, puts map[string][]byte, dels []string) error {
	if v.failNext {
		v.failNext = false
		v.log = append(v.log, "commit-failed")
		return errors.New("vault: transport failed")
	}
	names := make([]string, 0, len(puts))
	for k, val := range puts {
		v.rows[k] = slices.Clone(val)
		names = append(names, k)
	}
	for _, k := range dels {
		delete(v.rows, k)
	}
	slices.Sort(names)
	v.log = append(v.log, "commit "+strings.Join(names, ","))
	return nil
}

func (v *vault) snapshot() map[string][]byte {
	out := map[string][]byte{}
	for k, val := range v.rows {
		out[k] = slices.Clone(val)
	}
	return out
}

type nopCommitter struct{}

func (nopCommitter) Commit(context.Context, map[string][]byte, []string) error { return nil }

func bundleOf(t *testing.T, ctx context.Context, s *Store, d *wastore.Device) *prekey.Bundle {
	t.Helper()
	pks, err := s.GetOrGenPreKeys(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	pk := pks[0]
	return prekey.NewBundle(d.RegistrationID, 1, optional.NewOptionalUint32(pk.KeyID), d.SignedPreKey.KeyID,
		ecc.NewDjbECPublicKey(*pk.Pub), ecc.NewDjbECPublicKey(*d.SignedPreKey.Pub), *d.SignedPreKey.Signature,
		identity.NewKey(ecc.NewDjbECPublicKey(*d.IdentityKey.Pub)))
}

type wire struct {
	id     string
	preKey bool
	body   []byte
}

// Criterion 11 and edge cases 6.2: 200 messages between two real libsignal
// devices, one on this store over a vault that fails or whose process stops at
// every point of the 6.2 table. Every message reaches the backend exactly once,
// none is undecryptable, and each acknowledgement follows the vault commits
// that hold its session change and its queue item.
func TestSignalStateIsCommittedBeforeTheAcknowledgement(t *testing.T) {
	ctx := context.Background()
	v := newVault()
	a := New(nil, v)
	devA := a.NewDevice()
	if err := devA.Save(ctx); err != nil {
		t.Fatal(err)
	}
	b := New(nil, nopCommitter{})
	devB := b.NewDevice()
	addrA, addrB := protocol.NewSignalAddress("100000000000001", 1), protocol.NewSignalAddress("200000000000001", 1)
	builderB := session.NewBuilderFromSignal(devB, addrA, wastore.SignalProtobufSerializer)
	if err := builderB.ProcessBundle(ctx, bundleOf(t, ctx, a, devA)); err != nil {
		t.Fatal(err)
	}
	cipherB := session.NewCipher(builderB, addrA)

	// Meta's side: messages queue until acknowledged.
	var pending []wire
	for i := 0; i < 200; i++ {
		ct, err := cipherB.Encrypt(ctx, []byte(fmt.Sprintf("message %03d", i)))
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, wire{id: fmt.Sprintf("mid.%03d", i), preKey: ct.Type() == protocol.PREKEY_TYPE, body: ct.Serialize()})
	}

	delivered := map[string]int{} // the backend, which ignores a repeated message id
	posted := map[string]string{} // q: rows posted, by message id
	acked := map[string]bool{}
	faults := []string{"", "fail-txn", "stop-after-txn", "fail-queue", "stop-after-queue", "stop-after-ack", "fail-clear"}

	restarts := 0
	restart := func() {
		restarts++
		a = New(v.snapshot(), v)
		d, err := a.LoadDevice()
		if err != nil {
			t.Fatal(err)
		}
		devA = d
	}
	// The connector posts every q: row it finds after a restart, then removes it (T65 C2).
	postQueue := func() {
		for k, val := range v.snapshot() {
			if !strings.HasPrefix(k, "q:") {
				continue
			}
			id := strings.TrimPrefix(k, "q:")
			if _, ok := posted[id]; !ok {
				delivered[id]++
			}
			posted[id] = string(val)
			if err := v.Commit(ctx, nil, []string{k}); err != nil {
				t.Fatal(err)
			}
		}
	}

	for round := 0; len(pending) > 0; round++ {
		if round > 5000 {
			t.Fatal("no progress")
		}
		msg := pending[0]
		fault := faults[round%len(faults)]
		builderA := session.NewBuilderFromSignal(devA, addrB, wastore.SignalProtobufSerializer)
		cipherA := session.NewCipher(builderA, addrB)
		h := sha256.Sum256(msg.body)

		// whatsmeow's bufferedDecrypt with EnableDecryptedEventBuffer.
		buf, err := a.GetBufferedEvent(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		var plaintext []byte
		switch {
		case buf != nil && buf.Plaintext == nil:
			// Already processed: whatsmeow acknowledges again and dispatches nothing.
			acked[msg.id] = true
			v.log = append(v.log, "ack "+msg.id)
			pending = pending[1:]
			continue
		case buf != nil:
			plaintext = buf.Plaintext
		default:
			if fault == "fail-txn" {
				v.failNext = true
			}
			err = a.DoDecryptionTxn(ctx, func(ctx context.Context) error {
				var pt []byte
				var innerErr error
				if msg.preKey {
					pkm, perr := protocol.NewPreKeySignalMessageFromBytes(msg.body, wastore.SignalProtobufSerializer.PreKeySignalMessage, wastore.SignalProtobufSerializer.SignalMessage)
					if perr != nil {
						return perr
					}
					pt, innerErr = cipherA.DecryptMessage(ctx, pkm)
				} else {
					sm, perr := protocol.NewSignalMessageFromBytes(msg.body, wastore.SignalProtobufSerializer.SignalMessage)
					if perr != nil {
						return perr
					}
					pt, innerErr = cipherA.Decrypt(ctx, sm)
				}
				if innerErr != nil {
					return innerErr
				}
				plaintext = pt
				return a.PutBufferedEvent(ctx, h, pt, time.Now())
			})
			if err != nil {
				if !errors.Is(err, ErrCommit) {
					t.Fatalf("message %s became undecryptable: %v", msg.id, err)
				}
				// No receipt: Meta sends it again; the in-memory copy kept the old session.
				continue
			}
			if fault == "stop-after-txn" {
				restart()
				continue
			}
		}

		// The handler queues the item in the vault; success only after that commit.
		if fault == "fail-queue" {
			v.failNext = true
		}
		if err := v.Commit(ctx, map[string][]byte{"q:" + msg.id: plaintext}, nil); err != nil {
			continue // handler failed: no receipt
		}
		if fault == "stop-after-queue" {
			restart()
			postQueue()
			continue
		}
		acked[msg.id] = true
		v.log = append(v.log, "ack "+msg.id)
		pending = pending[1:]
		if fault == "stop-after-ack" {
			restart()
			postQueue()
			continue
		}
		if fault == "fail-clear" {
			v.failNext = true
		}
		_ = a.ClearBufferedEventPlaintext(ctx, h)
		postQueue()
	}
	postQueue()

	failed := 0
	for _, line := range v.log {
		if line == "commit-failed" {
			failed++
		}
	}
	if failed < 60 || restarts < 60 {
		t.Fatalf("the faults did not run: %d failed commits, %d restarts", failed, restarts)
	}
	t.Logf("%d messages, %d failed commits, %d restarts, %d log lines", len(delivered), failed, restarts, len(v.log))
	if len(delivered) != 200 {
		t.Fatalf("delivered %d of 200", len(delivered))
	}
	for id, n := range delivered {
		if n != 1 {
			t.Fatalf("%s delivered %d times", id, n)
		}
		want := "message " + strings.TrimPrefix(id, "mid.")
		if posted[id] != want {
			t.Fatalf("%s: got %q", id, posted[id])
		}
	}
	// Each acknowledgement comes after a commit holding its queue item, and the
	// commit before that held the session change and the buffered plaintext.
	for i, line := range v.log {
		if !strings.HasPrefix(line, "ack ") {
			continue
		}
		id := strings.TrimPrefix(line, "ack ")
		queued, session := -1, -1
		for j := i - 1; j >= 0; j-- {
			if queued < 0 && strings.HasPrefix(v.log[j], "commit ") && strings.Contains(v.log[j], "q:"+id) {
				queued = j
			}
			if session < 0 && strings.HasPrefix(v.log[j], "commit ") && strings.Contains(v.log[j], sessionPrefix) && strings.Contains(v.log[j], bufferPrefix) {
				session = j
			}
		}
		if queued < 0 || session < 0 || session > queued {
			if queued < 0 && session < 0 {
				// A resend acknowledged as already processed: its first ack was checked already.
				continue
			}
			t.Fatalf("ack %s without its commits before it (queue %d, session %d)", id, queued, session)
		}
	}
}

func TestWritesOutsideADecryptionCommitBeforeReturning(t *testing.T) {
	ctx := context.Background()
	v := newVault()
	s := New(nil, v)
	if err := s.PutIdentity(ctx, "1:1", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, ok := v.rows[identityPrefix+"1:1"]; !ok {
		t.Fatal("identity not in the vault when the method returned")
	}
	v.failNext = true
	if err := s.PutSession(ctx, "1:1", []byte("x")); !errors.Is(err, ErrCommit) {
		t.Fatalf("want ErrCommit, got %v", err)
	}
	if ok, _ := s.HasSession(ctx, "1:1"); ok {
		t.Fatal("a failed commit changed the in-memory copy")
	}
	// A failed decryption transaction rolls back every write it made.
	v.failNext = true
	err := s.DoDecryptionTxn(ctx, func(ctx context.Context) error {
		if err := s.PutSession(ctx, "2:1", []byte("y")); err != nil {
			return err
		}
		if got, _ := s.GetSession(ctx, "2:1"); !bytes.Equal(got, []byte("y")) {
			t.Fatal("the transaction does not see its own write")
		}
		return nil
	})
	if !errors.Is(err, ErrCommit) {
		t.Fatalf("want ErrCommit, got %v", err)
	}
	if ok, _ := s.HasSession(ctx, "2:1"); ok {
		t.Fatal("a failed transaction left its write")
	}
}

func TestTheDeviceRestoresFromTheVault(t *testing.T) {
	ctx := context.Background()
	v := newVault()
	s := New(nil, v)
	d := s.NewDevice()
	d.PushName = "Ana"
	if err := d.Save(ctx); err != nil {
		t.Fatal(err)
	}
	r := New(v.snapshot(), v)
	got, err := r.LoadDevice()
	if err != nil {
		t.Fatal(err)
	}
	if *got.IdentityKey.Priv != *d.IdentityKey.Priv || *got.NoiseKey.Pub != *d.NoiseKey.Pub || got.RegistrationID != d.RegistrationID || got.PushName != "Ana" || *got.SignedPreKey.Signature != *d.SignedPreKey.Signature {
		t.Fatal("the restored device differs")
	}
	// whatsmeow deletes its own device when Meta signs it out: every row stays (6.3).
	before := v.snapshot()
	if err := got.Delete(ctx); !errors.Is(err, ErrKept) || got.ID != nil && got.Deleted || len(v.snapshot()) != len(before) || !r.HasDevice() {
		t.Fatal(err)
	}
	if err := r.Forget(ctx); err != nil {
		t.Fatal(err)
	}
	if len(v.rows) != 0 {
		t.Fatalf("delete left %d rows", len(v.rows))
	}
}
