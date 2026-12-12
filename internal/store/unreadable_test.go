package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// whatsmeow acknowledges and drops what it decrypted and cannot decode. The store has set it aside with the decryption,
// before that acknowledgement; and when that commit fails there is no acknowledgement.
func TestWhatWhatsmeowDropsIsKeptBeforeItIsAcknowledged(t *testing.T) {
	p := newPhone(t)
	p.store.Unreadable = func(plaintext []byte) (string, []byte, bool) {
		return "s:aside:x", plaintext, strings.HasPrefix(string(plaintext), "\xff")
	}
	p.send(t, "3EB0.good", transport(t, "fine"))
	if _, aside := p.vault.rows["s:aside:x"]; aside || len(p.got) != 1 {
		t.Fatal("a readable message was set aside")
	}
	p.vault.failNext = true
	again := p.send(t, "3EB0.bad", []byte("\xff\xff not a message"))
	if _, aside := p.vault.rows["s:aside:x"]; aside || p.out.acks("3EB0.bad") != 0 {
		t.Fatalf("acknowledged, or kept in part, after a failed commit: %v", p.out.lines)
	}
	again()
	if string(p.vault.rows["s:aside:x"]) != "\xff\xff not a message" || p.out.acks("3EB0.bad") != 1 || len(p.got) != 1 {
		t.Fatalf("%q, %v", p.vault.rows["s:aside:x"], p.out.lines)
	}
	// A group's plaintext changes no one-to-one session: it is not kept (criterion 13).
	err := p.store.DoDecryptionTxn(context.Background(), func(ctx context.Context) error {
		delete(p.vault.rows, "s:aside:x")
		return p.store.PutBufferedEvent(ctx, [32]byte{1}, []byte("\xff group"), time.Now())
	})
	if _, aside := p.vault.rows["s:aside:x"]; aside || err != nil {
		t.Fatalf("%v", err)
	}
}
