package filter

import (
	"fmt"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

const self = "100000000000001"

// direct is a kept fixture: a person in the inbox, in a thread of type typ.
func direct(typ provider.ThreadType) provider.Thread {
	return provider.Thread{
		ID:       "thread-1",
		Type:     typ,
		Folder:   provider.FolderInbox,
		PeerID:   "100000000000002",
		PeerKind: provider.PeerPerson,
		PeerName: "Ana Customer",
	}
}

func with(t provider.Thread, change func(*provider.Thread)) provider.Thread {
	change(&t)
	return t
}

func TestKeepByThreadType(t *testing.T) {
	cases := []struct {
		name string
		typ  provider.ThreadType
		keep bool
	}{
		{"ONE_TO_ONE", 1, true},
		{"GROUP", 2, false},
		{"type 3 (room)", 3, false},
		{"type 4", 4, false},
		{"MARKETPLACE", 5, false},
		{"type 6", 6, false},
		{"TINCAN_ONE_TO_ONE", 7, true},
		{"type 8", 8, false},
		{"type 9", 9, false},
		{"CARRIER_MESSAGING_ONE_TO_ONE (SMS)", 10, false},
		{"type 11", 11, false},
		{"type 12", 12, false},
		{"TINCAN_ONE_TO_ONE_DISAPPEARING", 13, true},
		{"PAGE_FOLLOW_UP", 14, false},
		{"ENCRYPTED_OVER_WA_ONE_TO_ONE", 15, true},
		{"ENCRYPTED_OVER_WA_GROUP", 16, false},
		{"AI_BOT", provider.ThreadAIBot, false},
		{"unknown 0", 0, false},
		{"unknown 999", 999, false},
	}
	for typ := provider.ThreadCommunityFirst; typ <= provider.ThreadCommunityLast; typ++ {
		cases = append(cases, struct {
			name string
			typ  provider.ThreadType
			keep bool
		}{fmt.Sprintf("community type %d", typ), typ, false})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Keep(direct(c.typ), self); got != c.keep {
				t.Fatalf("Keep(type %d) = %v, want %v", c.typ, got, c.keep)
			}
		})
	}
}

func TestKeepByPeerFolderAndSelf(t *testing.T) {
	base := direct(provider.ThreadOneToOne)
	cases := []struct {
		name   string
		thread provider.Thread
		self   string
		keep   bool
	}{
		{"person in the inbox", base, self, true},
		{"person in the archive", with(base, func(t *provider.Thread) { t.Folder = provider.FolderArchive }), self, true},
		{"message request", with(base, func(t *provider.Thread) { t.Folder = provider.FolderRequests }), self, false},
		{"encrypted message request", with(direct(provider.ThreadEncryptedOverWAOneToOne), func(t *provider.Thread) { t.Folder = provider.FolderRequests }), self, false},
		{"spam folder", with(base, func(t *provider.Thread) { t.Folder = provider.FolderSpam }), self, false},
		{"encrypted chat in spam", with(direct(provider.ThreadEncryptedOverWAOneToOne), func(t *provider.Thread) { t.Folder = provider.FolderSpam }), self, false},
		{"other folder", with(base, func(t *provider.Thread) { t.Folder = provider.FolderOther }), self, false},
		{"unknown folder", with(base, func(t *provider.Thread) { t.Folder = "" }), self, false},
		{"a Page", with(base, func(t *provider.Thread) { t.PeerKind = provider.PeerPage }), self, false},
		{"a business", with(base, func(t *provider.Thread) { t.PeerKind = provider.PeerBusiness }), self, false},
		{"Meta AI in a one-to-one thread", with(base, func(t *provider.Thread) { t.PeerKind = provider.PeerAI }), self, false},
		{"unknown peer kind", with(base, func(t *provider.Thread) { t.PeerKind = provider.PeerUnknown }), self, false},
		{"empty peer kind", with(base, func(t *provider.Thread) { t.PeerKind = "" }), self, false},
		{"chat with oneself", with(base, func(t *provider.Thread) { t.PeerID = self }), self, false},
		{"no peer id", with(base, func(t *provider.Thread) { t.PeerID = "" }), self, false},
		{"own id not known yet", base, "", false},
		{"disappearing chat with a person", direct(provider.ThreadTincanOneToOneDisappearing), self, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Keep(c.thread, c.self); got != c.keep {
				t.Fatalf("Keep = %v, want %v", got, c.keep)
			}
		})
	}
}

// T120 "Message requests": only an encrypted request of a direct chat with a person is held; nothing else is.
func TestOnlyAnEncryptedRequestIsHeld(t *testing.T) {
	req := func(th provider.Thread) provider.Thread { th.Folder = provider.FolderRequests; return th }
	cases := []struct {
		name   string
		thread provider.Thread
		self   string
		held   bool
	}{
		{"encrypted request", req(direct(provider.ThreadEncryptedOverWAOneToOne)), self, true},
		{"old thread that moved to encryption, in requests", with(req(direct(provider.ThreadOneToOne)), func(t *provider.Thread) { t.Encrypted = true }), self, true},
		{"unencrypted request", req(direct(provider.ThreadOneToOne)), self, false},
		{"encrypted chat in the inbox", direct(provider.ThreadEncryptedOverWAOneToOne), self, false},
		{"encrypted chat in spam", with(direct(provider.ThreadEncryptedOverWAOneToOne), func(t *provider.Thread) { t.Folder = provider.FolderSpam }), self, false},
		{"encrypted request from a Page", with(req(direct(provider.ThreadEncryptedOverWAOneToOne)), func(t *provider.Thread) { t.PeerKind = provider.PeerPage }), self, false},
		{"encrypted request, own id not known", req(direct(provider.ThreadEncryptedOverWAOneToOne)), "", false},
		{"encrypted group request", req(direct(provider.ThreadType(16))), self, false},
	}
	for _, c := range cases {
		if got := Held(c.thread, c.self); got != c.held {
			t.Errorf("%s: Held = %v, want %v", c.name, got, c.held)
		}
		if Keep(c.thread, c.self) && c.thread.Folder == provider.FolderRequests {
			t.Errorf("%s: a request is kept", c.name)
		}
	}
}
