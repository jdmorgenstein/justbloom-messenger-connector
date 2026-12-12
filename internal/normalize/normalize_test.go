package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

var (
	sentAt = time.UnixMilli(1764417600000).UTC()
	thread = provider.Thread{ID: "t1", Type: provider.ThreadOneToOne, Folder: provider.FolderInbox, PeerID: "200", PeerKind: provider.PeerPerson, PeerName: " Ana Customer "}
)

func msg(c provider.Content) provider.Message {
	return provider.Message{ThreadID: "t1", ID: "m1", SentAt: sentAt, Content: c}
}

func TestKindsAndLines(t *testing.T) {
	cases := []struct {
		name     string
		message  provider.Message
		kind     string
		body     string
		download bool
	}{
		{"text", msg(provider.Content{Kind: provider.ContentText, Text: "Do you have lavender?"}), "text", "Do you have lavender?", false},
		{"photo", msg(provider.Content{Kind: provider.ContentPhoto}), "image", "[Photo — not downloaded]", false},
		{"photo with caption", msg(provider.Content{Kind: provider.ContentPhoto, Caption: " my order "}), "image", "[Photo — not downloaded]\nmy order", false},
		{"video", msg(provider.Content{Kind: provider.ContentVideo, Caption: "look"}), "video", "[Video — not downloaded]\nlook", false},
		{"file", msg(provider.Content{Kind: provider.ContentFile, Caption: "invoice"}), "document", "[File — not downloaded]\ninvoice", false},
		{"audio file", msg(provider.Content{Kind: provider.ContentAudioFile}), "document", "[Audio file — not downloaded]", false},
		{"sticker", msg(provider.Content{Kind: provider.ContentSticker}), "sticker", "[Sticker]", false},
		{"gif", msg(provider.Content{Kind: provider.ContentGIF, Caption: "ha"}), "video", "[GIF — not downloaded]\nha", false},
		{"location", msg(provider.Content{Kind: provider.ContentLocation}), "unsupported", "[Location]", false},
		{"shared contact", msg(provider.Content{Kind: provider.ContentContact, ContactName: "Bea\nSmith"}), "unsupported", "[Shared contact: Bea Smith]", false},
		{"poll", msg(provider.Content{Kind: provider.ContentPoll, PollQuestion: "Which oil?"}), "unsupported", "[Poll: Which oil?]", false},
		{"call", msg(provider.Content{Kind: provider.ContentCall}), "unsupported", "[Call]", false},
		{"shared post", msg(provider.Content{Kind: provider.ContentSharedPost, Caption: "see"}), "unsupported", "[Shared post — not downloaded]\nsee", false},
		{"payment", msg(provider.Content{Kind: provider.ContentPayment}), "unsupported", "[Payment]", false},
		{"unknown kind", msg(provider.Content{Kind: "mystery"}), "unsupported", "[Unsupported Messenger message]", false},
		{"unsupported kind", msg(provider.Content{Kind: provider.ContentUnsupported}), "unsupported", "[Unsupported Messenger message]", false},
		{"voice", msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1", Size: 300, MIME: "audio/mp4"}}), "audio", "", true},
		{"voice with caption", msg(provider.Content{Kind: provider.ContentVoice, Caption: " hi ", Media: &provider.MediaRef{ID: "a1"}}), "audio", "hi", true},
		{"voice gone", msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1", Gone: true}}), "unsupported", "[Voice message — no longer available]", false},
		{"voice without media", msg(provider.Content{Kind: provider.ContentVoice}), "unsupported", "[Voice message — no longer available]", false},
		{"voice known too large", msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1", Size: VoiceLimit + 1, MIME: "audio/ogg"}}), "unsupported", "[Voice message — too large]", false},
		{"voice at the limit", msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1", Size: VoiceLimit, MIME: "audio/ogg"}}), "audio", "", true},
		{"voice known bad MIME", msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1", MIME: "audio/x-caf"}}), "unsupported", "[Unsupported Messenger message]", false},
	}
	viewOnce := func(c provider.Content) provider.Message {
		m := msg(c)
		m.ViewOnce = true
		return m
	}
	undecryptable := msg(provider.Content{Kind: provider.ContentText, Text: "ignored"})
	undecryptable.Undecryptable = true
	cases = append(cases, []struct {
		name     string
		message  provider.Message
		kind     string
		body     string
		download bool
	}{
		{"view-once photo", viewOnce(provider.Content{Kind: provider.ContentPhoto, Caption: "secret"}), "unsupported", "[View-once photo — not stored]", false},
		{"view-once video", viewOnce(provider.Content{Kind: provider.ContentVideo}), "unsupported", "[View-once video — not stored]", false},
		{"view-once voice", viewOnce(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1"}}), "unsupported", "[View-once voice message — not stored]", false},
		{"undecryptable", undecryptable, "unsupported", "[Message could not be read]", false},
	}...)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, ok := Normalize(c.message, thread)
			if !ok {
				t.Fatal("stored nothing")
			}
			if r.Item.Kind != c.kind || r.Item.Body != c.body {
				t.Fatalf("got %q %q, want %q %q", r.Item.Kind, r.Item.Body, c.kind, c.body)
			}
			if (r.Download != nil) != c.download {
				t.Fatalf("download = %v, want %v", r.Download != nil, c.download)
			}
			if r.Item.Voice != nil {
				t.Fatal("voice set before any download")
			}
		})
	}
}

func TestNoticesStoreNothing(t *testing.T) {
	for _, k := range []provider.ContentKind{provider.ContentReaction, provider.ContentReceipt, provider.ContentTyping, provider.ContentAdmin} {
		if r, ok := Normalize(msg(provider.Content{Kind: k, Text: "changed the theme"}), thread); ok {
			t.Fatalf("%s stored %+v", k, r.Item)
		}
	}
}

func TestItemFields(t *testing.T) {
	m := msg(provider.Content{Kind: provider.ContentText, Text: "hi"})
	r, _ := Normalize(m, thread)
	it := r.Item
	if it.RemoteID != "t1:m1" || it.PeerID != "200" || it.Direction != "inbound" || it.SentAt != 1764417600000 || it.Name != "Ana Customer" || it.ExpiresAt != 0 {
		t.Fatalf("item %+v", it)
	}
	m.FromSelf = true
	if r, _ := Normalize(m, thread); r.Item.Direction != "outbound" {
		t.Fatalf("own message direction %q", r.Item.Direction)
	}
}

func TestTimers(t *testing.T) {
	m := msg(provider.Content{Kind: provider.ContentText, Text: "gone soon"})
	m.ExpiresAt = sentAt.Add(time.Hour)
	if r, _ := Normalize(m, thread); r.Item.ExpiresAt != sentAt.Add(time.Hour).UnixMilli() {
		t.Fatalf("expiresAt %d", r.Item.ExpiresAt)
	}
	m.ExpiresAt = time.Time{}
	m.Timer = 5 * time.Minute
	if r, _ := Normalize(m, thread); r.Item.ExpiresAt != sentAt.Add(5*time.Minute).UnixMilli() {
		t.Fatalf("message timer expiresAt %d", r.Item.ExpiresAt)
	}
	m.Timer = 0
	disappearing := thread
	disappearing.Type = provider.ThreadTincanOneToOneDisappearing
	disappearing.Timer = 24 * time.Hour
	if r, _ := Normalize(m, disappearing); r.Item.ExpiresAt != sentAt.Add(24*time.Hour).UnixMilli() {
		t.Fatalf("chat timer expiresAt %d", r.Item.ExpiresAt)
	}
}

func TestWithVoice(t *testing.T) {
	r, ok := Normalize(msg(provider.Content{Kind: provider.ContentVoice, Caption: "listen", Media: &provider.MediaRef{ID: "a1"}}), thread)
	if !ok || r.Download == nil || r.Download.ID != "a1" {
		t.Fatalf("result %+v", r)
	}
	data := []byte("OggS voice")
	item, upload := WithVoice(r, data, "audio/ogg; codecs=opus")
	sum := sha256.Sum256(data)
	if !upload || item.Kind != "audio" || item.Body != "listen" || item.Voice == nil || item.Voice.SHA256 != hex.EncodeToString(sum[:]) || item.Voice.Size != int64(len(data)) || item.Voice.MIME != "audio/ogg" {
		t.Fatalf("item %+v voice %+v upload %v", item, item.Voice, upload)
	}
	for _, mime := range []string{"audio/mp4", "audio/aac", "AUDIO/MPEG", "audio/ogg"} {
		if _, upload := WithVoice(r, data, mime); !upload {
			t.Fatalf("%s refused", mime)
		}
	}
	for _, mime := range []string{"", "audio/webm", "audio/wav", "video/mp4", "application/octet-stream", "audio/ogg2"} {
		item, upload := WithVoice(r, data, mime)
		if upload || item.Voice != nil || item.Kind != "unsupported" || item.Body != "[Unsupported Messenger message]\nlisten" {
			t.Fatalf("%q: %+v upload %v", mime, item, upload)
		}
	}
	big := make([]byte, VoiceLimit+1)
	item, upload = WithVoice(r, big, "audio/ogg")
	if upload || item.Voice != nil || item.Body != "[Voice message — too large]\nlisten" {
		t.Fatalf("too large: %+v upload %v", item, upload)
	}
	item, upload = WithVoice(r, nil, "audio/ogg")
	if upload || item.Body != "[Voice message — no longer available]\nlisten" {
		t.Fatalf("empty: %+v upload %v", item, upload)
	}
	if item := VoiceUnavailable(r); item.Body != "[Voice message — no longer available]\nlisten" || item.Voice != nil {
		t.Fatalf("unavailable: %+v", item)
	}
}

func TestItemJSONShape(t *testing.T) {
	m := msg(provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{ID: "a1"}})
	m.ExpiresAt = time.UnixMilli(1764421200000)
	r, _ := Normalize(m, thread)
	item, _ := WithVoice(r, []byte("abc"), "audio/aac")
	b, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"remoteId":"t1:m1","peerId":"200","direction":"inbound","kind":"audio","body":"","sentAt":1764417600000,"name":"Ana Customer","expiresAt":1764421200000,"voice":{"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","size":3,"mime":"audio/aac"}}`
	if string(b) != want {
		t.Fatalf("json\n got %s\nwant %s", b, want)
	}
	bare, _ := Normalize(msg(provider.Content{Kind: provider.ContentText, Text: "x"}), provider.Thread{PeerID: "200"})
	b, _ = json.Marshal(bare.Item)
	if want := `{"remoteId":"t1:m1","peerId":"200","direction":"inbound","kind":"text","body":"x","sentAt":1764417600000}`; string(b) != want {
		t.Fatalf("json\n got %s\nwant %s", b, want)
	}
}

func TestEditsAndDeletes(t *testing.T) {
	if body, ok := Edited(provider.Edit{ThreadID: "t1", MessageID: "m1", Text: "fixed", TargetKind: provider.ContentText}); !ok || body != "fixed" {
		t.Fatalf("text edit %q %v", body, ok)
	}
	for _, k := range []provider.ContentKind{provider.ContentVoice, provider.ContentPhoto, ""} {
		if _, ok := Edited(provider.Edit{Text: "x", TargetKind: k}); ok {
			t.Fatalf("edit of %q replaced the body", k)
		}
	}
	got := Deleted(provider.Unsend{ThreadID: "t1", MessageIDs: []string{"m1", "m2"}})
	if strings.Join(got, ",") != "t1:m1,t1:m2" {
		t.Fatalf("deleted %v", got)
	}
}

// The backend counts a body as JavaScript does: an emoji is two. A body it would refuse would be lost.
func TestClipCountsAsTheBackendDoes(t *testing.T) {
	got := clip(strings.Repeat("😀", 20000), MaxBody)
	if n := len(utf16.Encode([]rune(got))); n != MaxBody {
		t.Fatalf("%d units", n)
	}
	if got := clip("a"+strings.Repeat("😀", 20000), MaxBody); len(utf16.Encode([]rune(got))) != MaxBody-1 {
		t.Fatal("an emoji was cut in half")
	}
}

func TestClip(t *testing.T) {
	long := strings.Repeat("é", MaxBody+5)
	r, _ := Normalize(msg(provider.Content{Kind: provider.ContentText, Text: long}), thread)
	if n := len([]rune(r.Item.Body)); n != MaxBody {
		t.Fatalf("body has %d characters", n)
	}
	r, _ = Normalize(msg(provider.Content{Kind: provider.ContentText, Text: "a\xffb"}), thread)
	if r.Item.Body != "a�b" {
		t.Fatalf("invalid UTF-8 kept: %q", r.Item.Body)
	}
}
