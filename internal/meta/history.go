package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waArmadilloBackupMessage"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	watypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/mautrix-meta/pkg/messagix/methods"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func otid() string { return strconv.FormatInt(methods.GenerateEpochID(), 10) }

// History implements provider.Provider.
func (p *Provider) History() provider.History { return (*history)(p) }

type history Provider

func (h *history) secure() *securehistory.Client {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.client == nil || !h.client.IsAuthenticated() {
		return nil
	}
	return h.client.GetSecureHistoryClient()
}

func (h *history) HasBackup(ctx context.Context) error {
	sh := h.secure()
	if sh == nil {
		return provider.ErrNoPINBackup
	}
	backup, err := sh.GetBackup(ctx)
	if errors.Is(err, securehistory.ErrNoPINBackup) {
		return provider.ErrNoPINBackup
	} else if err != nil {
		return stopError(err)
	}
	h.mu.Lock()
	h.backup = backup
	h.mu.Unlock()
	return nil
}

// SubmitPIN recovers the backup's key with the PIN and enrols a history
// device. The enrolment is committed before Meta is told of it and again with
// its id, so a device Meta knows is never one the vault has forgotten.
func (h *history) SubmitPIN(ctx context.Context, pin string) (provider.PINResult, error) {
	sh := h.secure()
	h.mu.Lock()
	backup, self, saved := h.backup, h.selfID, h.saved
	h.mu.Unlock()
	if sh == nil || backup == nil || saved == nil {
		return provider.PINResult{}, provider.ErrUnreachable
	}
	recovery, err := sh.RecoverPIN(ctx, backup, []byte(pin))
	if err != nil {
		return pinError(err)
	}
	virtual, err := sh.GetVirtualDevice(ctx, backup, self, recovery.Code)
	if err != nil {
		return provider.PINResult{}, pinFailed(err)
	}
	epochs, err := virtual.DeriveEpochs()
	if err != nil {
		return provider.PINResult{}, provider.ErrUnreachable
	}
	device, err := h.store.LoadDevice()
	if err != nil {
		return provider.PINResult{}, err
	}
	enrollment, err := virtual.PrepareDevice(backup.ID, sh.RegistrationID, device.IdentityKey, epochs)
	if err != nil {
		return provider.PINResult{}, provider.ErrUnreachable
	}
	if err := h.saveDevice(ctx, enrollment.Device); err != nil {
		return provider.PINResult{}, err
	}
	enrolled, err := sh.AddDevice(ctx, enrollment)
	if err != nil {
		return provider.PINResult{}, errors.Join(pinFailed(err), h.saveDevice(ctx, nil))
	}
	return provider.PINResult{Accepted: true}, h.saveDevice(ctx, enrolled)
}

// pinError tells a wrong PIN (with Meta's count) from anything else.
func pinError(err error) (provider.PINResult, error) {
	var re *securehistory.RecoveryError
	if errors.As(err, &re) && re.AttemptsRemaining != nil {
		if *re.AttemptsRemaining == 0 {
			return provider.PINResult{}, &provider.LoginError{Code: provider.ErrCodeHistoryPINLimit}
		}
		return provider.PINResult{TriesLeft: *re.AttemptsRemaining}, nil
	}
	return provider.PINResult{}, pinFailed(err)
}

// pinFailed is a request of the PIN's that failed: a stop by its name, and anything else as not answered.
func pinFailed(err error) error {
	if code := stopCode(err); code != "" {
		return &provider.LoginError{Code: code}
	} else if refused(err) {
		return provider.ErrPINRefused
	}
	return provider.ErrUnreachable
}

// saveDevice commits the history device in l:login, and keeps it in memory only once that landed.
func (h *history) saveDevice(ctx context.Context, d *securehistory.Device) error {
	h.mu.Lock()
	if h.saved == nil {
		h.mu.Unlock()
		return errors.New("meta: not signed in")
	}
	next := *h.saved
	next.HistoryDevice = d
	row, err := json.Marshal(next)
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if err := h.vault.Commit(ctx, map[string][]byte{"l:login": row}, nil); err != nil {
		return err
	}
	h.mu.Lock()
	h.saved.HistoryDevice = d
	h.mu.Unlock()
	return nil
}

// Threads lists every encrypted one-to-one chat: those Meta listed, and the
// older ones it lists on request (sync group 95, as the bridge asks for them).
func (h *history) Threads(ctx context.Context) ([]provider.Thread, error) {
	p := (*Provider)(h)
	h.mu.Lock()
	client := h.client
	h.mu.Unlock()
	if client != nil && client.IsAuthenticated() {
		last := int64(-1)
		for i := 0; i < 500; i++ {
			store, tbl, err := client.FetchMoreThreads(ctx, 95)
			if err != nil {
				return nil, stopError(err)
			}
			if tbl == nil || store == nil {
				break
			}
			if !p.take(ctx, tbl) {
				return nil, errors.New("meta: a thread page was not committed")
			}
			if !store.HasMoreBefore || store.MinThreadKey == last {
				break
			}
			last = store.MinThreadKey
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []provider.Thread
	for _, t := range h.threads {
		if t.Encrypted {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// FetchPage reads one page of a chat's backup, newest first.
func (h *history) FetchPage(ctx context.Context, req provider.PageRequest) (provider.HistoryPage, error) {
	h.mu.Lock()
	arc, self, from := h.archive, h.selfID, h.histStart
	var device *securehistory.Device
	if h.saved != nil {
		device = h.saved.HistoryDevice
	}
	h.mu.Unlock()
	if arc == nil || device == nil || device.ID == "" {
		return provider.HistoryPage{}, provider.ErrUnreachable
	}
	before := time.Now().Add(24 * time.Hour).UnixMilli()
	if req.Before != "" {
		n, err := strconv.ParseInt(req.Before, 10, 64)
		if err != nil {
			return provider.HistoryPage{}, err
		}
		before = n
	}
	rng, err := arc.FetchMessages(ctx, device, req.ThreadID, true, before, min(max(req.Count, 1), provider.MaxPageSize))
	if err != nil {
		// The library has no typed error for this answer.
		if strings.Contains(err.Error(), "archive thread was not found") {
			return provider.HistoryPage{}, provider.ErrNotFound
		}
		return provider.HistoryPage{}, stopError(err)
	}
	if rng.Epochs != nil && len(rng.Epochs.Edges) > 0 {
		// New backup epochs come with the page; they are committed before the page is used.
		if device, err = device.WithEpochs(rng.Epochs); err != nil {
			return provider.HistoryPage{}, err
		}
		if err := h.saveDevice(ctx, device); err != nil {
			return provider.HistoryPage{}, err
		}
	}
	page := provider.HistoryPage{ThreadID: req.ThreadID, Done: !*rng.Range.HasMoreBefore, Before: strconv.FormatInt(rng.Range.Before, 10)}
	if !page.Done && rng.Range.Before >= before && req.Before != "" {
		return provider.HistoryPage{}, errors.New("meta: the backup's pages do not move back")
	}
	// Nothing sent before the history start goes out, and the first page that reaches it ends the chat's reading
	// (T120 step 5). Until Just Bloom has told it, the whole backup is read.
	early := func(at int64) bool { return !from.IsZero() && at < from.UnixMilli() }
	if early(rng.Range.Before) {
		page.Done = true
	}
	seen := map[string]bool{}
	for _, m := range rng.Decrypt(ctx, device, req.ThreadID, self, false) {
		if m.Message != nil && early(m.Message.TimestampMS) {
			seen[m.ID] = true
			page.Done = true
			continue
		}
		msg, keep, err := (*Provider)(h).archived(m, req.ThreadID)
		if errors.Is(err, errRevoked) {
			page.Unsent = append(page.Unsent, m.ID)
			seen[m.ID] = true
			continue
		}
		if err != nil {
			// One message that cannot be read stays one line; it never ends the import. It is set aside
			// with its chat and read again after the next start (edge cases 224); with no room the page waits.
			if !(*Provider)(h).setAside(ctx, "backup", req.ThreadID, m.ID, backupOf(m)) {
				return provider.HistoryPage{}, errors.New("meta: no room to set a backup message aside")
			}
			msg = provider.Message{ThreadID: req.ThreadID, ID: m.ID, SentAt: time.UnixMilli(m.Message.TimestampMS), Undecryptable: true}
			keep = true
		}
		if keep {
			page.Messages = append(page.Messages, msg)
		}
		seen[m.ID] = true
	}
	for _, m := range rng.Messages {
		// The library leaves out what it cannot decrypt; it is stored as a line, not lost without a trace.
		if m != nil && (seen[m.ID] && m.ID != "" || m.Protobufs != nil && hasTag(m.Protobufs.Tags, "EB_VISIBILITY_METADATA")) {
			continue
		}
		if m == nil || m.ID == "" || m.Protobufs == nil {
			page.Lost++ // nothing to store it under: counted, not left out without a trace
			continue
		}
		at := int64(0)
		switch {
		case m.Protobufs.MinosMessage != nil:
			at = m.Protobufs.MinosMessage.Timestamp
		case m.Protobufs.Message != nil:
			at = m.Protobufs.Message.TimestampMS
		}
		if early(at) {
			page.Done = true
			continue
		}
		if at > 0 {
			page.Messages = append(page.Messages, provider.Message{ThreadID: req.ThreadID, ID: m.ID, SentAt: time.UnixMilli(at), Undecryptable: true})
		} else {
			page.Lost++
		}
	}
	return page, nil
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// errRevoked: the backup shows the message unsent for everyone.
var errRevoked = errors.New("meta: unsent for everyone")

// archived maps one message of the backup, with its latest edit applied.
func (p *Provider) archived(m *securehistory.DecryptedMessage, thread string) (provider.Message, bool, error) {
	parent, ok, err := p.decodeBackup(m.Message.Message, m.Message.TimestampMS, thread)
	if err != nil || !ok {
		return provider.Message{}, false, err
	}
	var edit *waConsumerApplication.ConsumerApplication_EditMessage
	var editedAt int64
	for _, s := range m.Supplementals {
		if s == nil || s.Message.GetMetadata() == nil {
			continue
		}
		at := s.Message.GetMetadata().GetTimestampMS()
		sup, ok, err := p.decodeBackup(s.Message, at, thread)
		if err != nil || !ok {
			continue // a reaction or a kind that stores nothing
		}
		app, _ := sup.Message.(*waConsumerApplication.ConsumerApplication)
		if app.GetPayload().GetApplicationData().GetRevoke() != nil {
			return provider.Message{}, false, errRevoked // unsent for everyone: never imported, and never back
		}
		e := app.GetPayload().GetContent().GetEditMessage()
		if e == nil || e.GetMessage() == nil || sup.Info.Sender != parent.Info.Sender || e.GetKey().GetID() != "" && e.GetKey().GetID() != parent.Info.ID {
			continue
		}
		if edit == nil || at > editedAt {
			edit, editedAt = e, at
		}
	}
	ev, keep := p.fbEvent(parent, thread)
	if !keep || ev.Kind != provider.EventMessage {
		return provider.Message{}, false, nil
	}
	if edit != nil && ev.Message.Content.Kind == provider.ContentText {
		ev.Message.Content.Text = edit.GetMessage().GetText()
	}
	if ev.Message.Content.Kind == provider.ContentVoice {
		p.archivedMedia(parent, m.Attachments, ev.Message)
	}
	return *ev.Message, true, nil
}

// archivedMedia points a voice message at the backup's copy of its file: the original path has expired.
func (p *Provider) archivedMedia(parent *events.FBMessage, attachments []securehistory.ArchiveAttachment, msg *provider.Message) {
	app, _ := parent.Message.(*waConsumerApplication.ConsumerApplication)
	t, err := app.GetPayload().GetContent().GetAudioMessage().Decode()
	if err != nil {
		return
	}
	media := t.GetIntegral().GetTransport()
	for _, a := range attachments {
		if a.URL != "" && a.ObjectID == media.GetAncillary().GetObjectID() && media.GetIntegral() != nil {
			next := proto.Clone(media).(*waMediaTransport.WAMediaTransport)
			next.Integral.DirectPath = proto.String(a.URL)
			c, _ := consumerMedia(next)
			msg.Content.Media = c
		}
	}
}

// decodeBackup opens one backup record. ok is false for a record that holds no message.
func (p *Provider) decodeBackup(m *waArmadilloBackupMessage.BackupMessage, at int64, thread string) (*events.FBMessage, bool, error) {
	var out events.FBMessage
	switch payload := m.GetPayload().(type) {
	case *waArmadilloBackupMessage.BackupMessage_EncryptedTransportMessage:
		var app waMsgApplication.MessageApplication
		if err := proto.Unmarshal(payload.EncryptedTransportMessage, &app); err != nil {
			return nil, false, fmt.Errorf("meta: malformed backup message: %w", err)
		}
		var err error
		if out, err = whatsmeow.DecodeFBApplication(&app); err != nil {
			return nil, false, err
		}
	case *waArmadilloBackupMessage.BackupMessage_EncryptedTransportEvent,
		*waArmadilloBackupMessage.BackupMessage_EncryptedTransportLocallyTransformedMessage,
		*waArmadilloBackupMessage.BackupMessage_MiTransportAdminMessage:
		return nil, false, nil
	default:
		return nil, false, errors.New("meta: a backup record with no payload")
	}
	md := m.GetMetadata()
	if md.GetMessageID() == "" || md.GetSenderID() == "" || at <= 0 {
		return nil, false, errors.New("meta: a backup record with no metadata")
	}
	out.Info = watypes.MessageInfo{
		MessageSource: watypes.MessageSource{Chat: watypes.NewJID(thread, watypes.MessengerServer), Sender: watypes.NewJID(md.GetSenderID(), watypes.MessengerServer), IsFromMe: md.GetSenderID() == p.self()},
		ID:            md.GetMessageID(),
		Timestamp:     time.UnixMilli(at),
	}
	return &out, true, nil
}

// backupBody is a backup message as set aside: its records, opened, as the library gave them.
type backupBody struct {
	ID          string                            `json:"id"`
	Parent      []byte                            `json:"parent"`
	At          int64                             `json:"at"`
	Sups        map[string]backupSup              `json:"sups,omitempty"`
	Attachments []securehistory.ArchiveAttachment `json:"attachments,omitempty"`
}

type backupSup struct {
	Msg []byte `json:"msg"`
	At  int64  `json:"at"`
}

func backupOf(m *securehistory.DecryptedMessage) []byte {
	b := backupBody{ID: m.ID, At: m.Message.TimestampMS, Sups: map[string]backupSup{}, Attachments: m.Attachments}
	b.Parent, _ = proto.Marshal(m.Message.Message)
	for k, s := range m.Supplementals {
		if s != nil {
			raw, _ := proto.Marshal(s.Message)
			b.Sups[k] = backupSup{Msg: raw, At: s.TimestampMS}
		}
	}
	out, _ := json.Marshal(b)
	return out
}

// rereadBackup maps a backup message set aside, if this version can decode it.
func (p *Provider) rereadBackup(a aside) ([]threadEvent, bool) {
	var b backupBody
	var parent waArmadilloBackupMessage.BackupMessage
	if json.Unmarshal(a.Body, &b) != nil || proto.Unmarshal(b.Parent, &parent) != nil {
		return nil, false
	}
	m := &securehistory.DecryptedMessage{ID: b.ID, Message: &securehistory.DecryptedProtobuf{Message: &parent, TimestampMS: b.At}, Supplementals: map[string]*securehistory.DecryptedProtobuf{}, Attachments: b.Attachments}
	for k, s := range b.Sups {
		var sup waArmadilloBackupMessage.BackupMessage
		if proto.Unmarshal(s.Msg, &sup) != nil {
			return nil, false
		}
		m.Supplementals[k] = &securehistory.DecryptedProtobuf{Message: &sup, TimestampMS: s.At}
	}
	msg, keep, err := p.archived(m, a.Thread)
	if errors.Is(err, errRevoked) {
		return []threadEvent{{a.Thread, unsent(a.Thread, m.ID), 0}}, true
	}
	if err != nil {
		return nil, false
	}
	if !keep {
		return nil, true // unsent, or nothing to store: the line stays as it is
	}
	msg.ThreadID = a.Thread
	return []threadEvent{{a.Thread, provider.Event{Kind: provider.EventMessage, Message: &msg}, len(a.Body)}}, true
}
