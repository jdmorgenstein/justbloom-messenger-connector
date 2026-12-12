package service

import (
	"strings"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T120 step 5 (edge cases 17): a page of several chats is one delivery, each message in its own chat, and
// each chat is marked as taken from.
func TestAPageOfSeveralChatsIsOneDelivery(t *testing.T) {
	w := newWorld(t)
	w.signIn(t)
	carla := fake.DirectThread("200000000000001", "200000000000001", "Carla")
	dana := fake.DirectThread("200000000000002", "200000000000002", "Dana")
	w.fake.PushThread(carla)
	w.fake.PushThread(dana)
	group := provider.Thread{ID: "900000000000001", Type: provider.ThreadGroup, Folder: provider.FolderInbox}
	w.fake.PushThread(group)
	before := len(w.crm.deliveries())
	w.fake.PushPage(provider.HistoryPage{Messages: []provider.Message{
		w.fake.MessageIn(carla, "mid.c1", fake.Text("One")),
		w.fake.MessageIn(dana, "mid.d1", fake.Text("Two")),
		w.fake.MessageIn(group, "mid.g1", fake.Text("Not ours")),
		w.fake.MessageIn(carla, "mid.c2", fake.Text("Three")),
	}})
	waitFor(t, "the delivery", func() bool { return len(w.crm.deliveries()) > before })
	waitFor(t, "both chats marked", func() bool {
		d := w.vault.dump()
		return strings.Contains(d, provider.TookRow(carla.ID)) && strings.Contains(d, provider.TookRow(dana.ID))
	})
	var got []string
	n := 0
	for _, d := range w.crm.deliveries()[before:] {
		items, ok := d["items"].([]any)
		if !ok {
			continue
		}
		n++
		for _, it := range items {
			got = append(got, it.(map[string]any)["remoteId"].(string))
		}
	}
	all := strings.Join(got, " ")
	if n != 1 || len(got) != 3 || strings.Contains(all, "mid.g1") || !strings.Contains(all, carla.ID) || !strings.Contains(all, dana.ID) {
		t.Fatalf("%d deliveries: %v", n, got)
	}
	if strings.Contains(w.vault.dump(), provider.TookRow(group.ID)) {
		t.Fatal("a chat not kept was marked")
	}
}
