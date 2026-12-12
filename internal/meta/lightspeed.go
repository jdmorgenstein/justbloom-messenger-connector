package meta

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/methods"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

type contact struct {
	name   string
	person bool
}

const editLimit = 5000

// handleMeta is messagix's event handler. It returns only once everything the
// table carries is in the vault: messagix acknowledges the frame after that,
// and in no other case (dgw/persistentstream.go, receiveFrame).
func (p *Provider) handleMeta(ctx context.Context, raw any) {
	switch evt := raw.(type) {
	case *table.LSTable:
		p.handlePush(evt)
	case *messagix.ConnectedEvent:
		p.tellSeen(SeenSocket, "")
		p.setSynced(true)
	case *messagix.ReconnectedEvent:
		p.tellSeen(SeenSocketAgain, "")
		p.setSynced(true)
		p.mu.Lock()
		p.catchingUp, p.reconnects = true, p.reconnects+1 // the mark stands still until what came since the cursor is committed
		p.mu.Unlock()
	case *messagix.TransientDisconnectEvent:
		p.tellSeen(SeenSocketDown, "")
		p.setSynced(false)
		if why := stopWord(evt.Err); why != "" {
			p.stopped(p.alive(), why)
			return
		}
		// messagix retries by itself; only a failed sync needs the inbox loaded again (as the bridge).
		if errors.Is(evt.Err, messagix.ErrFatalSocketSyncError) {
			go p.emit(p.alive(), provider.Event{Kind: provider.EventReconnect})
		}
	case *messagix.PermanentErrorEvent:
		p.stopped(p.alive(), string(provider.StopSignedOut))
	}
}

// folders are the names messagix sees. Anything else, spam included, is kept out (edge cases 9.1).
var folders = map[string]provider.Folder{
	"inbox": provider.FolderInbox, "archived": provider.FolderArchive,
	"pending": provider.FolderRequests, "other": provider.FolderRequests,
	"spam": provider.FolderSpam,
	// A chat that moved to encryption: its old unencrypted row names these (the bridge's
	// pkg/connector/events.go:45-48). The inbox and the archive stay kept, the requests stay requests.
	"e2ee_cutover": provider.FolderInbox, "e2ee_cutover_archived": provider.FolderArchive,
	"e2ee_cutover_pending": provider.FolderRequests, "e2ee_cutover_other": provider.FolderRequests,
}

func folderOf(name string) provider.Folder {
	if f, ok := folders[name]; ok {
		return f
	}
	return provider.FolderOther
}

func threadType(t table.ThreadType) provider.ThreadType {
	if t == table.AI_BOT {
		return provider.ThreadAIBot
	}
	return provider.ThreadType(t)
}

// handlePush takes what messagix's frame goroutine hands over, and does not return before it is committed. What came
// on Lightspeed's own push stream moves the mark once committed (reading.go, notePush).
func (p *Provider) handlePush(evt *table.LSTable) {
	life := p.alive()
	received := time.Now()
	p.mu.Lock()
	p.uncommitted++
	seq := p.reconnects
	p.mu.Unlock()
	committed, stream := false, false
	defer func() { // also when the connection ended and the goroutine exits
		p.mu.Lock()
		p.uncommitted--
		if committed {
			p.notePush(evt, received, stream, seq)
		}
		p.mu.Unlock()
	}()
	p.tellTable(SeenPush, evt)
	p.tellLive(evt) // a sync's answer is not the push stream
	p.mu.Lock()
	stream = p.synced
	p.mu.Unlock()
	for wait := 100 * time.Millisecond; !p.take(life, evt); wait = min(wait*2, 30*time.Second) {
		select {
		case <-life.Done():
			// Ends messagix's frame goroutine: returning would acknowledge what is in no vault.
			runtime.Goexit()
		case <-time.After(wait):
		}
	}
	committed = true
	p.mu.Lock()
	client := p.client
	p.mu.Unlock()
	if client != nil {
		client.PostHandlePublishResponse(evt)
	}
}

// take commits one Lightspeed table's events to the intake: contacts and
// threads first, then messages in their order. It can be run again from the
// start: everything in it is keyed by id.
func (p *Provider) take(ctx context.Context, tbl *table.LSTable) bool {
	p.apply(tbl)
	deleted := map[string]bool{}
	for _, d := range tbl.LSDeleteThread {
		for _, id := range p.threadKeys(d.ThreadKey) {
			deleted[id] = true
		}
	}
	if !p.settleRequests(ctx, deleted) {
		return false
	}
	events, gaps, ok := p.eventsOf(ctx, tbl)
	if !ok || !p.keepGaps(ctx, gaps, true) || !p.keepEvents(ctx, events) || !p.keepGaps(ctx, gaps, false) {
		return false
	}
	p.mu.Lock()
	p.notify() // a chat that became known lets its rows go
	p.mu.Unlock()
	return true
}

// apply takes in what the table says about contacts and threads.
func (p *Provider) apply(tbl *table.LSTable) {
	p.mu.Lock()
	for _, c := range tbl.LSDeleteThenInsertContact {
		// unknown: the values of ContactType; the library has no enum. A row is a person only when its
		// gender is one the library lists for people and it carries no page type. Else it is kept out.
		p.contacts[c.Id] = contact{name: c.Name, person: c.PageType == 0 && c.Gender != table.NOT_A_PERSON}
	}
	for _, c := range tbl.LSVerifyContactRowExists {
		if known, ok := p.contacts[c.ContactId]; ok && !known.person {
			continue // a fuller row already said it is not a person
		}
		p.contacts[c.ContactId] = contact{name: c.Name, person: c.ContactIdType != table.ContactIDTypeSMSLocalID && c.Gender != table.NOT_A_PERSON}
	}
	for _, m := range tbl.LSVerifyHybridThreadExists {
		p.hybrid[m.ThreadKey] = m.ThreadJID
	}
	for _, m := range tbl.LSUpdateThreadAuthorityAndMappingWithOTIDFromJID {
		p.hybrid[m.ThreadKey] = m.ThreadJID
	}
	p.mu.Unlock()
	for _, t := range tbl.LSDeleteThenInsertThread {
		p.thread(t.ThreadKey, t.ThreadType, t.FolderName, t.ThreadName)
	}
	for _, t := range tbl.LSUpdateOrInsertThread {
		p.thread(t.ThreadKey, t.ThreadType, t.FolderName, t.ThreadName)
	}
	for _, t := range tbl.LSVerifyThreadExists {
		if _, known := p.threadOf(strconv.FormatInt(t.ThreadKey, 10)); !known {
			p.thread(t.ThreadKey, t.ThreadType, t.FolderName, "")
		} else {
			p.accept(t.ThreadKey, folderOf(t.FolderName))
		}
	}
	// Criterion 13: a request is accepted only by a row that says so. A thread row with a folder that is kept
	// does (above, and in thread); so does this one. LSDeleteThenInsertMessageRequest accepts nothing alone:
	// with a status other than 1 it goes with a thread row that says the inbox or the archive, which does.
	for _, m := range tbl.LSMoveThreadToInboxAndUpdateParent {
		p.accept(m.ThreadKey, provider.FolderInbox)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, t := range p.threads {
		// A contact row that came after its thread.
		if t.PeerKind != provider.PeerUnknown {
			continue
		}
		n, err := strconv.ParseInt(id, 10, 64)
		if c, ok := p.contacts[n]; ok && err == nil {
			t.PeerKind = provider.PeerPage
			if c.person {
				t.PeerKind, t.PeerName = provider.PeerPerson, c.name
			}
			p.threads[id] = t
		}
	}
}

// eventsOf lists the table's events, leaving out the threads that are known to be none of ours.
func (p *Provider) eventsOf(ctx context.Context, tbl *table.LSTable) ([]threadEvent, map[string]*gap, bool) {
	var out []threadEvent
	gaps := map[string]*gap{}
	add := func(thread string, ev provider.Event, size int) {
		out = append(out, threadEvent{thread, ev, size + 700})
	}
	upserts, inserts := tbl.WrapMessages()
	failed := failedTask(tbl)
	for _, up := range upserts {
		id := strconv.FormatInt(up.GetThreadKey(), 10)
		if !p.wanted(id) {
			continue
		}
		if !p.upsert(ctx, id, up, add, gaps, failed) {
			return nil, nil, false
		}
	}
	for _, m := range inserts {
		id := strconv.FormatInt(m.ThreadKey, 10)
		if !p.wanted(id) {
			if m.IsUnsent && p.took(id) {
				add(id, unsent(id, m.MessageId), 0)
			}
			continue
		}
		msg, ok := p.read(m)
		if !ok {
			if !p.setUnread(ctx, m) {
				return nil, nil, false
			}
			continue
		}
		if m.SenderId == p.selfNumber() && m.OfflineThreadingId != "" {
			// Our own send coming back: its temporary id gives way to the final one (case 60).
			add(id, provider.Event{Kind: provider.EventSent, Send: &provider.SendUpdate{ThreadID: id, PendingID: m.OfflineThreadingId, FinalID: m.MessageId}}, 0)
		}
		if m.IsUnsent {
			add(id, unsent(id, m.MessageId), 0)
			continue
		}
		add(id, provider.Event{Kind: provider.EventMessage, Message: &msg}, len(msg.Content.Text)+len(msg.Content.Caption))
	}
	for _, m := range tbl.LSDeleteThenInsertMessage {
		if id := strconv.FormatInt(m.ThreadKey, 10); m.IsUnsent && (p.wanted(id) || p.took(id)) {
			add(id, unsent(id, m.MessageId), 0)
		}
	}
	for _, m := range tbl.LSDeleteMessage {
		if id := strconv.FormatInt(m.ThreadKey, 10); p.wanted(id) || p.took(id) {
			add(id, unsent(id, m.MessageId), 0)
		}
	}
	for _, m := range tbl.LSEditMessage {
		if groupMessage(m.MessageID) {
			// T120 step 2: an edit in a group chat is dropped, as the group's messages are (criterion 13).
			continue
		}
		id := p.threadOfMessage(m.MessageID)
		if id == "" {
			// An edit row names no chat, and this id does not hold one: kept and counted, never lost unseen.
			body, _ := json.Marshal(m)
			if !p.setAside(ctx, "edit", "", m.MessageID, body) {
				return nil, nil, false
			}
			continue
		}
		if p.wanted(id) || p.took(id) {
			add(id, provider.Event{Kind: provider.EventEdit, Edit: &provider.Edit{ThreadID: id, MessageID: m.MessageID, Text: m.Text, TargetKind: provider.ContentText}}, len(m.Text))
		}
	}
	return out, gaps, true
}

func unsent(thread, id string) provider.Event {
	return provider.Event{Kind: provider.EventUnsend, Unsend: &provider.Unsend{ThreadID: thread, MessageIDs: []string{id}}}
}

// threadOfMessage finds an edited message's chat: this process has seen it, or
// the id itself holds it. A direct message's id starts with "c" and carries our
// account number XOR the other person's (messagix methods.ParseMessageIDFull).
func (p *Provider) threadOfMessage(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.inThread[id]; t != "" {
		return t
	}
	if full, err := methods.ParseMessageIDFull(id); err == nil && full.ChatType == 'c' && p.selfID != 0 {
		return strconv.FormatInt(full.ChatID^p.selfID, 10)
	}
	return ""
}

// groupMessage tells a message id of a group chat ("mid.$g..."), whose chat is never one Just Bloom reads.
func groupMessage(id string) bool {
	full, err := methods.ParseMessageIDFull(id)
	return err == nil && full.ChatType == 'g'
}

// read converts one message. ok is false when that failed inside the library's data.
func (p *Provider) read(m *table.WrappedMessage) (msg provider.Message, ok bool) {
	defer func() {
		if recover() != nil {
			msg, ok = provider.Message{}, false
		}
	}()
	if p.breaks != nil {
		p.breaks(m.MessageId)
	}
	return p.convert(m), true
}

// setUnread keeps a message that could not be converted, as Meta sent it.
func (p *Provider) setUnread(ctx context.Context, m *table.WrappedMessage) bool {
	body, err := json.Marshal(m)
	if err != nil {
		body = nil
	}
	return p.setAside(ctx, "lightspeed", strconv.FormatInt(m.ThreadKey, 10), m.MessageId, body)
}

// thread records a thread. A one-to-one thread's key is the other person's id;
// an encrypted one is keyed by its JID, which the hybrid mapping gives.
func (p *Provider) thread(key int64, kind table.ThreadType, folder, name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if jid, ok := p.hybrid[key]; ok && kind.IsWhatsApp() {
		key = jid
	}
	id := strconv.FormatInt(key, 10)
	t := provider.Thread{ID: id, Type: threadType(kind), Folder: folderOf(folder), PeerID: id, PeerName: name, PeerKind: provider.PeerUnknown, Encrypted: kind == table.ENCRYPTED_OVER_WA_ONE_TO_ONE}
	if c, ok := p.contacts[key]; ok {
		t.PeerKind = provider.PeerPage
		if c.person {
			t.PeerKind = provider.PeerPerson
		}
		if c.name != "" {
			t.PeerName = c.name
		}
	}
	if old, ok := p.threads[id]; ok && old.Encrypted || strings.HasPrefix(folder, "e2ee_cutover") {
		// The old unencrypted thread and the encrypted one with the same person are one chat (case 12.7).
		t.Encrypted = true
	}
	p.threads[id] = t
}

// accept moves a known message request into a folder that is kept; any other folder, or chat, it leaves.
func (p *Provider) accept(key int64, folder provider.Folder) {
	if folder != provider.FolderInbox && folder != provider.FolderArchive {
		return
	}
	ids := p.threadKeys(key)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range ids {
		if t, ok := p.threads[id]; ok && t.Folder == provider.FolderRequests {
			t.Folder = folder
			p.threads[id] = t
		}
	}
}

// known says whether a thread can already be judged as a direct chat with a person.
func (p *Provider) known(id string) bool {
	t, ok := p.threadOf(id)
	return ok && isKnown(t)
}

// upsert is what Meta pushes at connect. Messages newer than the thread's
// cursor (without one, the live start) were missed while the connector was away: they are live. The rest is history.
// An answer with a failed task (failed) opens and closes no gap.
func (p *Provider) upsert(ctx context.Context, id string, up *table.UpsertMessages, add func(string, provider.Event, int), gaps map[string]*gap, failed bool) bool {
	p.mu.Lock()
	cursor, seen := p.cursors[id]
	if !seen && !p.liveStart.IsZero() {
		cursor, seen = p.liveStart, true // a chat with no cursor is read from the live start (an accepted request too)
	}
	delivered, newer := cursor, false // the chat's own cursor, and whether the answer has a message after it
	if g := p.gaps[id]; g != nil {
		cursor, seen = time.UnixMilli(g.Until), true
	}
	p.mu.Unlock()
	page, size := provider.HistoryPage{ThreadID: id}, 0
	flush := func() {
		if len(page.Messages) > 0 {
			done := page
			add(id, provider.Event{Kind: provider.EventHistoryPage, Page: &done}, size)
			page, size = provider.HistoryPage{ThreadID: id}, 0
		}
	}
	for _, m := range up.Messages {
		if m.IsUnsent {
			// Learned from Meta's inbox at a reconnect: an unsend like any other, so it never comes back (T120 step 6).
			add(id, unsent(id, m.MessageId), 0)
			continue
		}
		newer = newer || time.UnixMilli(m.TimestampMs).After(delivered)
		msg, ok := p.read(m)
		if !ok {
			if !p.setUnread(ctx, m) {
				return false
			}
			continue
		}
		if seen && msg.SentAt.After(cursor) {
			add(id, provider.Event{Kind: provider.EventMessage, Message: &msg}, len(msg.Content.Text)+len(msg.Content.Caption))
			continue
		}
		page.Messages = append(page.Messages, msg)
		if size += len(msg.Content.Text) + len(msg.Content.Caption) + 700; len(page.Messages) >= 100 || size >= intakeRowBytes/2 {
			flush()
		}
	}
	flush()
	if r := up.Range; seen && r != nil && !failed {
		// Not back to the last message Just Bloom has: the page before it has to be asked for (T65 C4). What
		// is missing is committed with the messages, so neither a stop nor newer messages make it forgotten.
		if r.HasMoreBefore && time.UnixMilli(r.MinTimestampMs).After(cursor) {
			if r.MinMessageId != "" {
				gaps[id] = &gap{Until: cursor.UnixMilli(), Key: r.ThreadKey, RefTime: r.MinTimestampMs, RefID: r.MinMessageId, At: time.Now().UnixMilli()}
			} // with no message to ask from, an open gap stays as it is
		} else if !newer {
			// Back to it, or there is nothing before, and nothing in the answer is newer than the chat's cursor (the
			// activity can be a reaction). With a newer one, the gap closes once the session delivered it.
			gaps[id] = nil
		}
	}
	return true
}

func (p *Provider) selfNumber() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.selfID
}

func (p *Provider) convert(m *table.WrappedMessage) provider.Message {
	id := strconv.FormatInt(m.ThreadKey, 10)
	p.mu.Lock()
	if _, ok := p.inThread[m.MessageId]; !ok {
		p.inThread[m.MessageId] = id
		p.ids = append(p.ids, m.MessageId)
		if len(p.ids) > editLimit {
			delete(p.inThread, p.ids[0])
			p.ids = p.ids[1:]
		}
	}
	self := p.selfID
	p.mu.Unlock()
	out := provider.Message{ThreadID: id, ID: m.MessageId, FromSelf: m.SenderId == self, SentAt: time.UnixMilli(m.TimestampMs), Content: provider.Content{Kind: provider.ContentText, Text: m.Text}}
	if m.EphemeralDurationInSec > 0 {
		out.Timer = time.Duration(m.EphemeralDurationInSec) * time.Second
	}
	media := func(kind provider.ContentKind) { out.Content = provider.Content{Kind: kind, Caption: m.Text} }
	blob := func(t table.AttachmentType, link, mime string, size int64) {
		switch t {
		case table.AttachmentTypeImage:
			media(provider.ContentPhoto)
		case table.AttachmentTypeAnimatedImage:
			media(provider.ContentGIF)
		case table.AttachmentTypeVideo:
			media(provider.ContentVideo)
		case table.AttachmentTypeEphemeralImage:
			media(provider.ContentPhoto)
			out.ViewOnce = true
		case table.AttachmentTypeEphemeralVideo:
			media(provider.ContentVideo)
			out.ViewOnce = true
		case table.AttachmentTypeAudio:
			media(provider.ContentVoice)
			out.Content.Media = &provider.MediaRef{ID: "ls:" + link, Size: size, MIME: mime, Gone: link == ""}
		case table.AttachmentTypeSoundBite:
			media(provider.ContentAudioFile)
		case table.AttachmentTypeSticker, table.AttachmentTypeSelfieSticker, table.AttachmentTypeThirdPartySticker:
			media(provider.ContentSticker)
		case table.AttachmentTypeXMA, table.AttachmentTypeCatalogItem:
			media(provider.ContentSharedPost)
		case table.AttachmentTypeFile:
			media(provider.ContentFile)
		default:
			media(provider.ContentUnsupported)
		}
	}
	switch {
	case m.IsAdminMessage:
		out.Content = provider.Content{Kind: provider.ContentAdmin}
	case m.PollID != 0 && m.PollEventType != table.PollEventCreate:
		out.Content = provider.Content{Kind: provider.ContentAdmin}
	case m.PollID != 0:
		out.Content = provider.Content{Kind: provider.ContentPoll, PollQuestion: m.PollQuestion}
	case len(m.BlobAttachments) > 0:
		b := m.BlobAttachments[0]
		mime := b.AttachmentMimeType
		if mime == "" {
			mime = b.PlayableUrlMimeType
		}
		blob(b.AttachmentType, b.PlayableUrl, mime, b.Filesize)
	case len(m.Attachments) > 0:
		a := m.Attachments[0]
		blob(a.AttachmentType, a.PlayableUrl, a.PlayableUrlMimeType, 0)
	case len(m.Stickers) > 0 || m.StickerId != 0:
		out.Content = provider.Content{Kind: provider.ContentSticker}
	case len(m.XMAAttachments) > 0:
		// unknown: which shared cards are locations, calls or payments; the library types them all as XMA.
		media(provider.ContentSharedPost)
	}
	return out
}

// Hosts that serve Meta's media. Nothing else is ever fetched for a Lightspeed voice message.
func mediaHost(h string) bool {
	return h == "fbcdn.net" || strings.HasSuffix(h, ".fbcdn.net") || h == "fbsbx.com" || strings.HasSuffix(h, ".fbsbx.com") || strings.HasSuffix(h, ".facebook.com")
}

var mediaHTTP = &http.Client{Timeout: time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) > 3 || r.URL.Scheme != "https" || !mediaHost(r.URL.Hostname()) {
		return errors.New("meta: refused redirect")
	}
	return nil
}}

func downloadURL(ctx context.Context, link string) ([]byte, string, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || !mediaHost(u.Hostname()) {
		return nil, "", provider.ErrMediaUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, "", provider.ErrMediaUnavailable
	}
	resp, err := mediaHTTP.Do(req)
	if err != nil {
		return nil, "", provider.ErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, "", provider.ErrUnreachable
	} else if resp.StatusCode != http.StatusOK {
		return nil, "", provider.ErrMediaUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, normalize.VoiceLimit+1))
	if err != nil {
		return nil, "", provider.ErrUnreachable
	}
	return data, resp.Header.Get("Content-Type"), nil
}

// sendLightspeed sends one text to a thread with no encrypted chat. Exactly
// one task goes out: no read receipt (the bridge adds one), typing or presence
// task, and nothing is retried (cases 52, 53).
func (p *Provider) sendLightspeed(ctx context.Context, t provider.Thread, text string) (provider.SendResult, error) {
	p.mu.Lock()
	tasks := p.tasks
	p.mu.Unlock()
	key, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tasks == nil {
		return provider.SendResult{}, provider.ErrRejected
	}
	if err := tasks.WaitUntilCanSendMessages(ctx, 5*time.Second); err != nil {
		return provider.SendResult{}, provider.ErrRejected // nothing was written
	}
	otid := methods.GenerateEpochID()
	// Only a kept chat is replied to (filter.Keep): never a message request.
	tbl, err := tasks.ExecuteTasks(ctx, &socket.SendMessageTask{ThreadId: key, Otid: otid, Source: table.MESSENGER_INBOX_IN_THREAD, InitiatingSource: table.FACEBOOK_INBOX, SendType: table.TEXT, SyncGroup: 1, Text: text})
	if err != nil {
		return provider.SendResult{}, stopError(err) // it may have arrived: unknown
	}
	pending := strconv.FormatInt(otid, 10)
	if tbl != nil {
		for _, r := range tbl.LSReplaceOptimsiticMessage {
			if r.OfflineThreadingId == pending && r.MessageId != "" {
				// Answered with the temporary id; the final one follows as an event, as for any provider (case 60).
				go p.emit(p.alive(), provider.Event{Kind: provider.EventSent, Send: &provider.SendUpdate{ThreadID: t.ID, PendingID: pending, FinalID: r.MessageId}})
				return provider.SendResult{ThreadID: t.ID, MessageID: pending}, nil
			}
		}
		for _, f := range tbl.LSMarkOptimisticMessageFailed {
			if f.OTID == pending {
				return provider.SendResult{}, provider.ErrRejected
			}
		}
		for _, f := range tbl.LSHandleFailedTask {
			if f.OTID == pending {
				return provider.SendResult{}, provider.ErrRejected
			}
		}
	}
	return provider.SendResult{}, errors.New("meta: Meta did not confirm the message")
}
