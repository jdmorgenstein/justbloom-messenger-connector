// Package normalize turns a Messenger message in a direct chat into one
// delivery item (T120 edge cases 7.2 and 9.2).
//
// Text is text. A voice message is a recording the connector downloads and
// uploads (kind audio). Everything else is one stored line, with any caption
// on a new line. Reactions, read receipts, typing, theme and nickname changes
// and other admin notices store nothing. View-once media is never downloaded
// or stored: it is stored as its line only.
package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Limits.
const (
	VoiceLimit = 20 << 20 // 20 MiB, the existing recording limit
	MaxBody    = 32000    // characters
	MaxName    = 200      // characters
)

// Item kinds (edge cases 9.2).
const (
	KindImage       = "image"
	KindVideo       = "video"
	KindDocument    = "document"
	KindSticker     = "sticker"
	KindAudio       = "audio" // voice messages only
	KindText        = "text"
	KindUnsupported = "unsupported"
)

// Stored lines, exactly as edge cases 9.2 writes them.
const (
	LinePhoto           = "[Photo — not downloaded]"
	LineVideo           = "[Video — not downloaded]"
	LineFile            = "[File — not downloaded]"
	LineAudioFile       = "[Audio file — not downloaded]"
	LineSticker         = "[Sticker]"
	LineGIF             = "[GIF — not downloaded]"
	LineLocation        = "[Location]"
	LineCall            = "[Call]"
	LineSharedPost      = "[Shared post — not downloaded]"
	LinePayment         = "[Payment]"
	LineViewOncePhoto   = "[View-once photo — not stored]"
	LineViewOnceVideo   = "[View-once video — not stored]"
	LineViewOnceVoice   = "[View-once voice message — not stored]"
	LineVoiceGone       = "[Voice message — no longer available]"
	LineVoiceTooLarge   = "[Voice message — too large]"
	LineUnreadable      = "[Message could not be read]"
	LineUnsupported     = "[Unsupported Messenger message]"
	lineContactPrefix   = "[Shared contact: "
	linePollPrefix      = "[Poll: "
	lineBracketClose    = "]"
	directionInbound    = "inbound"
	directionOutbound   = "outbound"
	remoteIDSeparator   = ":"
	captionSeparator    = "\n"
	voiceMIMEParamStart = ";"
)

// LineContact is the stored line for a shared contact.
func LineContact(name string) string {
	return lineContactPrefix + clip(oneLine(name), MaxName) + lineBracketClose
}

// LinePoll is the stored line for a poll.
func LinePoll(question string) string {
	return linePollPrefix + clip(oneLine(question), MaxName) + lineBracketClose
}

// VoiceMIMEs is the voice upload allowlist (edge cases 7.2).
var VoiceMIMEs = []string{"audio/mp4", "audio/aac", "audio/mpeg", "audio/ogg"}

// VoiceMIME returns the allowlisted base type of a MIME type
// ("audio/ogg; codecs=opus" is audio/ogg), or false.
func VoiceMIME(mime string) (string, bool) {
	base := mime
	if i := strings.Index(base, voiceMIMEParamStart); i >= 0 {
		base = base[:i]
	}
	base = strings.ToLower(strings.TrimSpace(base))
	for _, allowed := range VoiceMIMEs {
		if base == allowed {
			return base, true
		}
	}
	return "", false
}

// Item is one delivery item, in the JSON shape of edge cases 7.2.
type Item struct {
	RemoteID  string `json:"remoteId"`
	PeerID    string `json:"peerId"`
	Direction string `json:"direction"`
	Kind      string `json:"kind"`
	Body      string `json:"body"`
	SentAt    int64  `json:"sentAt"`
	Name      string `json:"name,omitempty"`
	ExpiresAt int64  `json:"expiresAt,omitempty"`
	Voice     *Voice `json:"voice,omitempty"`
}

// Voice is an uploaded recording.
type Voice struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	MIME   string `json:"mime"`
}

// Result is a normalised message. Download is set for a voice message to
// fetch; WithVoice or VoiceUnavailable then completes the item.
type Result struct {
	Item     Item
	Download *provider.MediaRef
}

// RemoteID is a message's remote id, `<thread id>:<message id>`.
func RemoteID(threadID, messageID string) string {
	return threadID + remoteIDSeparator + messageID
}

// Normalize maps one message in thread t. It answers false for a message
// that stores nothing (reactions, receipts, typing, admin notices).
func Normalize(m provider.Message, t provider.Thread) (Result, bool) {
	body, kind, ref, ok := content(m)
	if !ok {
		return Result{}, false
	}
	item := Item{
		RemoteID:  RemoteID(m.ThreadID, m.ID),
		PeerID:    t.PeerID,
		Direction: directionInbound,
		Kind:      kind,
		Body:      clip(body, MaxBody),
		SentAt:    m.SentAt.UnixMilli(),
		Name:      clip(strings.TrimSpace(t.PeerName), MaxName),
	}
	if m.FromSelf {
		item.Direction = directionOutbound
	}
	switch {
	case !m.ExpiresAt.IsZero():
		item.ExpiresAt = m.ExpiresAt.UnixMilli()
	case m.Timer > 0:
		item.ExpiresAt = m.SentAt.Add(m.Timer).UnixMilli()
	case t.Timer > 0:
		item.ExpiresAt = m.SentAt.Add(t.Timer).UnixMilli()
	}
	return Result{Item: item, Download: ref}, true
}

func content(m provider.Message) (body, kind string, ref *provider.MediaRef, ok bool) {
	if m.Undecryptable {
		return LineUnreadable, KindUnsupported, nil, true
	}
	c := m.Content
	switch c.Kind {
	case provider.ContentReaction, provider.ContentReceipt, provider.ContentTyping, provider.ContentAdmin:
		return "", "", nil, false
	case provider.ContentText:
		return c.Text, KindText, nil, true
	case provider.ContentVoice:
		return voice(m)
	case provider.ContentPhoto:
		if m.ViewOnce {
			return LineViewOncePhoto, KindUnsupported, nil, true
		}
		return withCaption(LinePhoto, c.Caption), KindImage, nil, true
	case provider.ContentVideo:
		if m.ViewOnce {
			return LineViewOnceVideo, KindUnsupported, nil, true
		}
		return withCaption(LineVideo, c.Caption), KindVideo, nil, true
	case provider.ContentFile:
		return withCaption(LineFile, c.Caption), KindDocument, nil, true
	case provider.ContentAudioFile:
		return withCaption(LineAudioFile, c.Caption), KindDocument, nil, true
	case provider.ContentSticker:
		return LineSticker, KindSticker, nil, true
	case provider.ContentGIF:
		return withCaption(LineGIF, c.Caption), KindVideo, nil, true
	case provider.ContentLocation:
		return withCaption(LineLocation, c.Caption), KindUnsupported, nil, true
	case provider.ContentContact:
		return LineContact(c.ContactName), KindUnsupported, nil, true
	case provider.ContentPoll:
		return LinePoll(c.PollQuestion), KindUnsupported, nil, true
	case provider.ContentCall:
		return LineCall, KindUnsupported, nil, true
	case provider.ContentSharedPost:
		return withCaption(LineSharedPost, c.Caption), KindUnsupported, nil, true
	case provider.ContentPayment:
		return LinePayment, KindUnsupported, nil, true
	default:
		return withCaption(LineUnsupported, c.Caption), KindUnsupported, nil, true
	}
}

// voice decides before any download: view-once, gone, known to be too
// large, or a known MIME type outside the allowlist each store their line.
func voice(m provider.Message) (string, string, *provider.MediaRef, bool) {
	c := m.Content
	if m.ViewOnce {
		return LineViewOnceVoice, KindUnsupported, nil, true
	}
	if c.Media == nil || c.Media.Gone || c.Media.ID == "" {
		return withCaption(LineVoiceGone, c.Caption), KindUnsupported, nil, true
	}
	if c.Media.Size > VoiceLimit {
		return withCaption(LineVoiceTooLarge, c.Caption), KindUnsupported, nil, true
	}
	if c.Media.MIME != "" {
		if _, ok := VoiceMIME(c.Media.MIME); !ok {
			return withCaption(LineUnsupported, c.Caption), KindUnsupported, nil, true
		}
	}
	ref := *c.Media
	return clip(strings.TrimSpace(c.Caption), MaxBody), KindAudio, &ref, true
}

// WithVoice completes a voice item with the downloaded bytes. upload is true
// when the bytes go to the media route; a recording over 20 MiB, empty, or
// of a type outside the allowlist stores its line and uploads nothing.
func WithVoice(r Result, data []byte, mime string) (item Item, upload bool) {
	item = r.Item
	caption := item.Body
	if len(data) == 0 {
		return VoiceUnavailable(r), false
	}
	if len(data) > VoiceLimit {
		item.Kind, item.Body, item.Voice = KindUnsupported, clip(withCaption(LineVoiceTooLarge, caption), MaxBody), nil
		return item, false
	}
	base, ok := VoiceMIME(mime)
	if !ok {
		item.Kind, item.Body, item.Voice = KindUnsupported, clip(withCaption(LineUnsupported, caption), MaxBody), nil
		return item, false
	}
	sum := sha256.Sum256(data)
	item.Kind = KindAudio
	item.Voice = &Voice{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), MIME: base}
	return item, true
}

// VoiceUnavailable completes a voice item whose download Meta no longer
// serves (case 38).
func VoiceUnavailable(r Result) Item {
	item := r.Item
	item.Kind, item.Body, item.Voice = KindUnsupported, clip(withCaption(LineVoiceGone, item.Body), MaxBody), nil
	return item
}

// Edited is an edit's new body. Only a text message's body is replaced; any
// other kind answers false and keeps what is stored (criterion 18).
func Edited(e provider.Edit) (string, bool) {
	if e.TargetKind != provider.ContentText {
		return "", false
	}
	return clip(e.Text, MaxBody), true
}

// Deleted is the remote ids an unsend removes.
func Deleted(u provider.Unsend) []string {
	out := make([]string, 0, len(u.MessageIDs))
	for _, id := range u.MessageIDs {
		out = append(out, RemoteID(u.ThreadID, id))
	}
	return out
}

func withCaption(line, caption string) string {
	if c := strings.TrimSpace(caption); c != "" {
		return line + captionSeparator + c
	}
	return line
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// clip keeps at most n characters as the backend counts them (UTF-16 units,
// so an emoji is two and is never cut in half), and only valid UTF-8.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	units := 0
	for i, r := range s {
		if units += utf16.RuneLen(r); units > n {
			return s[:i]
		}
	}
	return s
}
