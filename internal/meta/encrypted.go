package meta

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waArmadilloApplication"
	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	watypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// handleE2EE is handleClient of whichever connection there is.
func (p *Provider) handleE2EE(raw any) bool { return p.handleClient(nil, raw) }

// handleClient is whatsmeow's handler. false means no receipt: Meta sends the message again.
func (p *Provider) handleClient(client *whatsmeow.Client, raw any) (ok bool) {
	ctx := p.alive()
	defer func() {
		// whatsmeow takes a panic as success and acknowledges. A message that breaks the
		// reader is set aside as it came; only then may it be acknowledged.
		if recover() != nil {
			ok = false
			if evt, is := raw.(*events.FBMessage); is {
				ok = p.setUnreadFB(ctx, evt)
			}
		}
		if !ok {
			p.resendSoon()
		}
	}()
	switch evt := raw.(type) {
	case *events.FBMessage:
		if !direct(evt.Info) {
			return true
		}
		ev, keep := p.readFB(evt, evt.Info.Chat.User)
		return !keep || p.keepE2EE(ctx, evt.Info.Chat.User, ev)
	case *events.UndecryptableMessage:
		if evt.DecryptFailMode == events.DecryptFailHide || !direct(evt.Info) {
			return true
		}
		return p.keepE2EE(ctx, evt.Info.Chat.User, provider.Event{Kind: provider.EventMessage, Message: &provider.Message{ThreadID: evt.Info.Chat.User, ID: evt.Info.ID, FromSelf: evt.Info.IsFromMe, SentAt: evt.Info.Timestamp, Undecryptable: true}})
	}
	p.encryptedState(ctx, client, raw)
	return true
}

// direct is false for a group: it is dropped at once.
func direct(info watypes.MessageInfo) bool {
	return !info.IsGroup && info.Chat.Server == watypes.MessengerServer
}

// keepE2EE commits an encrypted chat's event and answers whether it is in the
// vault. The chat is judged by its inbox row (a person, the folder): with no
// row yet, or with older events of it still waiting, it waits in the intake.
// unknown: whether Meta always sends a Lightspeed row for an encrypted chat.
func (p *Provider) keepE2EE(ctx context.Context, thread string, ev provider.Event) bool {
	if p.held(thread) {
		if p.pending(thread) {
			// Behind what of it waits: the intake loop holds them in their order.
			return p.keepEvents(ctx, []threadEvent{{thread, ev, 700}})
		}
		return p.holdRequests(ctx, thread, []provider.Event{ev}, nil)
	}
	if !p.wantedEvent(thread, ev) {
		return true
	}
	if t, ok := p.threadOf(thread); ok && p.known(thread) && !p.pending(thread) {
		return p.hand(ctx, t, ev)
	}
	size := 0
	if ev.Message != nil {
		size = len(ev.Message.Content.Text) + len(ev.Message.Content.Caption)
	}
	return p.keepEvents(ctx, []threadEvent{{thread, ev, size + 700}})
}

func (p *Provider) setUnreadFB(ctx context.Context, evt *events.FBMessage) bool {
	body, err := json.Marshal(struct {
		App      []byte
		ID, User string
		FromMe   bool
		At       time.Time
	}{marshalApp(evt.FBApplication), evt.Info.ID, evt.Info.Sender.User, evt.Info.IsFromMe, evt.Info.Timestamp})
	return err == nil && p.setAside(ctx, "encrypted", evt.Info.Chat.User, evt.Info.ID, body)
}

func marshalApp(app *waMsgApplication.MessageApplication) []byte {
	raw, _ := proto.Marshal(app)
	return raw
}

// reread tries a message that was set aside again. ok is false when it still cannot be read.
func (p *Provider) reread(a aside) (out []threadEvent, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	switch a.Kind {
	case "lightspeed":
		var m table.WrappedMessage
		if json.Unmarshal(a.Body, &m) != nil || m.LSInsertMessage == nil {
			return nil, false
		}
		msg := p.convert(&m)
		return []threadEvent{{a.Thread, provider.Event{Kind: provider.EventMessage, Message: &msg}, len(a.Body)}}, true
	case "edit":
		var m table.LSEditMessage
		if json.Unmarshal(a.Body, &m) != nil {
			return nil, false
		}
		if id := p.threadOfMessage(m.MessageID); id != "" {
			return []threadEvent{{id, provider.Event{Kind: provider.EventEdit, Edit: &provider.Edit{ThreadID: id, MessageID: m.MessageID, Text: m.Text, TargetKind: provider.ContentText}}, len(a.Body)}}, true
		}
	case "backup":
		return p.rereadBackup(a)
	case "encrypted":
		var e struct {
			App      []byte
			ID, User string
			FromMe   bool
			At       time.Time
		}
		var app waMsgApplication.MessageApplication
		if json.Unmarshal(a.Body, &e) != nil || proto.Unmarshal(e.App, &app) != nil {
			return nil, false
		}
		evt, err := whatsmeow.DecodeFBApplication(&app)
		if err != nil {
			return nil, false
		}
		evt.Info = watypes.MessageInfo{MessageSource: watypes.MessageSource{Chat: watypes.NewJID(a.Thread, watypes.MessengerServer), Sender: watypes.NewJID(e.User, watypes.MessengerServer), IsFromMe: e.FromMe}, ID: e.ID, Timestamp: e.At}
		ev, keep := p.fbEvent(&evt, a.Thread)
		if !keep {
			return nil, true
		}
		return []threadEvent{{a.Thread, ev, len(a.Body)}}, true
	}
	return nil, false
}

// readFB is fbEvent, with a seam for a message that breaks it.
func (p *Provider) readFB(evt *events.FBMessage, thread string) (provider.Event, bool) {
	if p.breaks != nil {
		p.breaks(evt.Info.ID)
	}
	return p.fbEvent(evt, thread)
}

// resendSoon drops and reopens the encrypted socket a while after something
// was not acknowledged: what was left is asked for again by connecting.
// unknown: whether Meta sends it again sooner, by itself.
func (p *Provider) resendSoon() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.resending {
		return
	}
	p.resending = true
	life := p.life
	time.AfterFunc(p.resendWait, func() {
		p.mu.Lock()
		p.resending = false
		e2ee := p.e2ee
		p.mu.Unlock()
		if e2ee != nil && (life == nil || life.Err() == nil) {
			e2ee.ResetConnection()
		}
	})
}

// fbEvent maps one decrypted message. keep is false when it stores nothing.
func (p *Provider) fbEvent(evt *events.FBMessage, thread string) (provider.Event, bool) {
	msg := provider.Message{ThreadID: thread, ID: evt.Info.ID, FromSelf: evt.Info.IsFromMe, SentAt: evt.Info.Timestamp}
	if s := evt.FBApplication.GetMetadata().GetChatEphemeralSetting(); s.GetEphemeralExpiration() > 0 {
		msg.Timer = time.Duration(s.GetEphemeralExpiration()) * time.Second
	}
	switch app := evt.Message.(type) {
	case *waConsumerApplication.ConsumerApplication:
		if revoke := app.GetPayload().GetApplicationData().GetRevoke(); revoke != nil {
			return provider.Event{Kind: provider.EventUnsend, Unsend: &provider.Unsend{ThreadID: thread, MessageIDs: []string{revoke.GetKey().GetID()}, Encrypted: true}}, revoke.GetKey().GetID() != ""
		}
		c := app.GetPayload().GetContent()
		if c == nil {
			return provider.Event{}, false
		}
		if edit := c.GetEditMessage(); edit != nil {
			return provider.Event{Kind: provider.EventEdit, Edit: &provider.Edit{ThreadID: thread, MessageID: edit.GetKey().GetID(), Text: edit.GetMessage().GetText(), TargetKind: provider.ContentText}}, true
		}
		msg.Content, msg.ViewOnce = consumer(c)
	case *waArmadilloApplication.Armadillo:
		c := app.GetPayload().GetContent()
		if c == nil || c.GetRavenActionNotifMessage() != nil {
			return provider.Event{}, false
		}
		msg.Content = provider.Content{Kind: provider.ContentUnsupported}
		if raven := c.GetRavenMessage(); raven != nil {
			msg.ViewOnce = raven.GetEphemeralType() != waArmadilloApplication.Armadillo_Content_RavenMessage_KEEP_IN_CHAT
			msg.Content.Kind = provider.ContentVideo
			if raven.GetImageMessage() != nil {
				msg.Content.Kind = provider.ContentPhoto
			}
		} else if c.GetExtendedContentMessage() != nil {
			msg.Content = provider.Content{Kind: provider.ContentSharedPost, Caption: c.GetExtendedContentMessage().GetMessageText()}
		}
	default:
		if evt.Message == nil {
			return provider.Event{}, false // a timer change
		}
		msg.Content = provider.Content{Kind: provider.ContentUnsupported}
	}
	return provider.Event{Kind: provider.EventMessage, Message: &msg}, true
}

func consumer(c *waConsumerApplication.ConsumerApplication_Content) (provider.Content, bool) {
	switch {
	case c.GetMessageText() != nil:
		return provider.Content{Kind: provider.ContentText, Text: c.GetMessageText().GetText()}, false
	case c.GetExtendedTextMessage() != nil:
		return provider.Content{Kind: provider.ContentText, Text: c.GetExtendedTextMessage().GetText().GetText()}, false
	case c.GetAudioMessage() != nil:
		audio := c.GetAudioMessage()
		if !audio.GetPTT() {
			return provider.Content{Kind: provider.ContentAudioFile}, false
		}
		out := provider.Content{Kind: provider.ContentVoice, Media: &provider.MediaRef{Gone: true}}
		if t, err := audio.Decode(); err == nil {
			if ref, err := consumerMedia(t.GetIntegral().GetTransport()); err == nil {
				out.Media = ref
			}
		}
		return out, false
	case c.GetImageMessage() != nil:
		return provider.Content{Kind: provider.ContentPhoto, Caption: c.GetImageMessage().GetCaption().GetText()}, false
	case c.GetVideoMessage() != nil:
		return provider.Content{Kind: provider.ContentVideo, Caption: c.GetVideoMessage().GetCaption().GetText()}, false
	case c.GetViewOnceMessage() != nil:
		if c.GetViewOnceMessage().GetVideoMessage() != nil {
			return provider.Content{Kind: provider.ContentVideo}, true
		}
		return provider.Content{Kind: provider.ContentPhoto}, true
	case c.GetDocumentMessage() != nil:
		return provider.Content{Kind: provider.ContentFile}, false
	case c.GetStickerMessage() != nil:
		return provider.Content{Kind: provider.ContentSticker}, false
	case c.GetLocationMessage() != nil, c.GetLiveLocationMessage() != nil:
		return provider.Content{Kind: provider.ContentLocation}, false
	case c.GetContactMessage() != nil:
		out := provider.Content{Kind: provider.ContentContact}
		if t, err := c.GetContactMessage().Decode(); err == nil {
			out.ContactName = t.GetAncillary().GetDisplayName()
		}
		return out, false
	case c.GetContactsArrayMessage() != nil:
		return provider.Content{Kind: provider.ContentContact, ContactName: c.GetContactsArrayMessage().GetDisplayName()}, false
	case c.GetPollCreationMessage() != nil:
		return provider.Content{Kind: provider.ContentPoll, PollQuestion: c.GetPollCreationMessage().GetName()}, false
	case c.GetReactionMessage() != nil, c.GetPollUpdateMessage() != nil:
		return provider.Content{Kind: provider.ContentReaction}, false
	}
	return provider.Content{Kind: provider.ContentUnsupported}, false
}

// consumerMedia keeps what a later download needs in the reference itself.
func consumerMedia(media *waMediaTransport.WAMediaTransport) (*provider.MediaRef, error) {
	raw, err := proto.Marshal(media)
	if err != nil {
		return nil, err
	}
	return &provider.MediaRef{ID: "wa:" + base64.RawURLEncoding.EncodeToString(raw), Size: int64(media.GetAncillary().GetFileLength()), MIME: media.GetAncillary().GetMimetype()}, nil
}

// Download implements provider.Provider for voice messages.
func (p *Provider) Download(ctx context.Context, ref provider.MediaRef) ([]byte, string, error) {
	if ref.Gone {
		return nil, "", provider.ErrMediaUnavailable
	}
	if link, ok := strings.CutPrefix(ref.ID, "ls:"); ok {
		return downloadURL(ctx, link)
	}
	raw, ok := strings.CutPrefix(ref.ID, "wa:")
	data, err := base64.RawURLEncoding.DecodeString(raw)
	var media waMediaTransport.WAMediaTransport
	if !ok || err != nil || proto.Unmarshal(data, &media) != nil {
		return nil, "", provider.ErrMediaUnavailable
	}
	p.mu.Lock()
	e2ee := p.e2ee
	p.mu.Unlock()
	if e2ee == nil {
		return nil, "", provider.ErrUnreachable
	}
	out, err := e2ee.DownloadFB(ctx, media.GetIntegral(), whatsmeow.MediaAudio)
	if err != nil {
		return nil, "", mediaError(err)
	}
	return out, media.GetAncillary().GetMimetype(), nil
}

// mediaError: only an answer that says the file is gone, or that it can never
// be opened, is the end of it. A 429 is a limit, as on every other call. Anything else is tried again.
func mediaError(err error) error {
	var answer whatsmeow.DownloadHTTPError
	if errors.As(err, &answer) && answer.Response != nil {
		if code := answer.StatusCode; code == 403 || code == 404 || code == 410 {
			return provider.ErrMediaUnavailable
		} else if code == 429 {
			return &provider.LoginError{Code: provider.ErrCodeRateLimited}
		}
		return provider.ErrUnreachable
	}
	for _, end := range []error{whatsmeow.ErrNoURLPresent, whatsmeow.ErrTooShortFile, whatsmeow.ErrInvalidMediaHMAC, whatsmeow.ErrInvalidMediaEncSHA256, whatsmeow.ErrInvalidMediaSHA256, whatsmeow.ErrFileLengthMismatch} {
		if errors.Is(err, end) {
			return provider.ErrMediaUnavailable
		}
	}
	return provider.ErrUnreachable
}

// Send implements provider.Provider: to the encrypted chat with the person
// when there is one, else to the Lightspeed thread (edge cases 9.5). Never retried.
func (p *Provider) Send(ctx context.Context, peerID, text string) (provider.SendResult, error) {
	p.mu.Lock()
	t, known := p.threads[peerID]
	e2ee := p.e2ee
	p.mu.Unlock()
	if !known {
		return provider.SendResult{}, provider.ErrRejected // no chat with this person: nothing is started for her
	}
	if !t.Encrypted {
		return p.sendLightspeed(ctx, t, text)
	}
	if e2ee == nil || !e2ee.IsLoggedIn() {
		return provider.SendResult{}, provider.ErrRejected
	}
	msg := &waConsumerApplication.ConsumerApplication{Payload: &waConsumerApplication.ConsumerApplication_Payload{Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{Content: &waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_MessageText{MessageText: &waCommon.MessageText{Text: proto.String(text)}}}}}}
	metadata := &waMsgApplication.MessageApplication_Metadata{}
	resp, err := e2ee.SendFBMessage(ctx, watypes.NewJID(peerID, watypes.MessengerServer), msg, metadata, whatsmeow.SendRequestExtra{ID: otid()})
	if err != nil {
		return provider.SendResult{}, stopError(err)
	}
	go p.uploadSent(peerID, resp.ID, msg, metadata)
	return provider.SendResult{ThreadID: peerID, MessageID: resp.ID, Final: true}, nil
}

// uploadSent adds a sent message to the encrypted history backup once a PIN
// was entered (edge cases 9.5), so it is there for her other devices. It is
// done once: a failure is logged and the sent message stands.
func (p *Provider) uploadSent(peerID, id string, msg *waConsumerApplication.ConsumerApplication, metadata *waMsgApplication.MessageApplication_Metadata) {
	p.mu.Lock()
	up, self := p.uploads, p.selfID
	var device *securehistory.Device
	if p.saved != nil {
		device = p.saved.HistoryDevice
	}
	p.mu.Unlock()
	other, err := strconv.ParseInt(peerID, 10, 64)
	number, err2 := strconv.ParseInt(id, 10, 64)
	if up == nil || device == nil || device.ID == "" || err != nil || err2 != nil || len(metadata.GetFrankingKey()) == 0 || !p.store.HasDevice() {
		return
	}
	identity, err := p.store.LoadDevice()
	if err != nil {
		return
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		return
	}
	transport, err := proto.Marshal(&waMsgApplication.MessageApplication{
		Payload: &waMsgApplication.MessageApplication_Payload{Content: &waMsgApplication.MessageApplication_Payload_SubProtocol{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload{
			FutureProof: waCommon.FutureProofBehavior_PLACEHOLDER.Enum(),
			SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload_ConsumerMessage{ConsumerMessage: &waCommon.SubProtocol{Payload: payload, Version: proto.Int32(whatsmeow.FBConsumerMessageVersion)}},
		}}},
		Metadata: metadata,
	})
	if err != nil {
		return
	}
	franking := hmac.New(sha256.New, metadata.GetFrankingKey())
	franking.Write(transport)
	ctx, cancel := context.WithTimeout(p.alive(), 2*time.Minute)
	defer cancel()
	err = up.UploadSentMessage(ctx, &securehistory.MinosSentMessage{
		BackupID: device.BackupID, SenderID: self, OtherUserID: other, MessageID: id,
		TimestampMS: number >> 22, TransportBytes: transport, FrankingTag: franking.Sum(nil),
		IdentityPriv: identity.IdentityKey.Priv, IdentityPub: identity.IdentityKey.Pub,
	})
	if err != nil {
		if why := stopWord(err); why != "" {
			p.stopped(p.alive(), why)
		}
		p.log.Warn().Msg("backup upload failed")
	}
}
