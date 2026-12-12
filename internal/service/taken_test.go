package service

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func (v *memVault) Key(name string) (string, error) { return "key:" + name, nil }

func (v *memVault) has(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.rows[name]
	return ok
}

// T120 criterion 13 ("Message requests"): the commit that queues a chat's first message, live or history,
// carries its marker, and a failed commit leaves neither. Once the chat moved to spam its edits and unsends
// still reach Just Bloom, and nothing else of it; a chat nothing was taken of passes on nothing.
func TestAMovedChatStillPassesOnTheEditsAndUnsendsOfWhatWasTaken(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	direct := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	past := fake.DirectThread("200000000000003", "200000000000003", "Eva")
	other := fake.DirectThread("200000000000002", "200000000000002", "Dora")
	for _, th := range []provider.Thread{direct, past, other} {
		w.fake.PushThread(th)
	}
	waitFor(t, "ready", func() bool { _, ok := w.crm.find(kind("state")); return ok })
	push := func(ev provider.Event) bool {
		done := make(chan bool, 1)
		ev.Ack = func(ok bool) { done <- ok }
		w.fake.Push(ev)
		return <-done
	}
	msg := w.fake.MessageIn(direct, "mid.1", fake.Text("Hello"))
	w.vault.arm(1)
	if push(provider.Event{Kind: provider.EventMessage, Message: &msg}) || w.vault.has(provider.TookRow(direct.ID)) {
		t.Fatal("a marker without its message")
	}
	if !push(provider.Event{Kind: provider.EventMessage, Message: &msg}) || !w.vault.has(provider.TookRow(direct.ID)) {
		t.Fatal("no marker with the first message")
	}
	old := w.fake.MessageIn(past, "mid.p", fake.Text("Long ago"))
	if !push(provider.Event{Kind: provider.EventHistoryPage, Page: &provider.HistoryPage{ThreadID: past.ID, Messages: []provider.Message{old}}}) || !w.vault.has(provider.TookRow(past.ID)) {
		t.Fatal("no marker with a history page")
	}
	if w.vault.has(provider.TookRow(other.ID)) {
		t.Fatal("a marker of a chat nothing was taken of")
	}
	for _, th := range []provider.Thread{direct, past, other} {
		th.Folder = provider.FolderSpam
		w.fake.PushThread(th)
		push(provider.Event{Kind: provider.EventEdit, Edit: &provider.Edit{ThreadID: th.ID, MessageID: "mid.1", Text: "Edited words", TargetKind: provider.ContentText}})
		push(provider.Event{Kind: provider.EventUnsend, Unsend: &provider.Unsend{ThreadID: th.ID, MessageIDs: []string{"mid.1"}}})
	}
	after := w.fake.MessageIn(direct, "mid.2", fake.Text("After the move"))
	push(provider.Event{Kind: provider.EventMessage, Message: &after})
	count := func(k, peer string) (n int) {
		for _, d := range w.crm.deliveries() {
			if d["type"] == k && d["peerId"] == peer {
				n++
			}
		}
		return
	}
	waitFor(t, "the edits and unsends", func() bool {
		return count("edited", direct.ID) == 1 && count("deleted", direct.ID) == 1 && count("edited", past.ID) == 1 && count("deleted", past.ID) == 1
	})
	time.Sleep(50 * time.Millisecond)
	if count("edited", other.ID)+count("deleted", other.ID) != 0 {
		t.Fatal("a chat nothing was taken of passed something on")
	}
	if strings.Contains(w.vault.dump(), "After the move") {
		t.Fatal("a message after the move was kept")
	}
	for _, d := range w.crm.deliveries() {
		if d["type"] == "messages" && strings.Contains(stringOf(d), "After the move") {
			t.Fatal("a message after the move was delivered")
		}
	}
}

// The marker survives a restart, and one that cannot be opened counts as there.
func TestAMarkerIsReadBackAndAnUnopenedOneCounts(t *testing.T) {
	g := &guarded{Vault: &memVault{opened: []string{"key:" + provider.TookRow("5")}}}
	g.seed(map[string][]byte{provider.TookRow("4"): []byte("1"), "q:0x": nil})
	if !g.Has(provider.TookRow("4")) || !g.Has(provider.TookRow("5")) || g.Has(provider.TookRow("6")) {
		t.Fatal("markers not read back")
	}
}

func stringOf(d map[string]any) string {
	body, _ := json.Marshal(d)
	return string(body)
}
