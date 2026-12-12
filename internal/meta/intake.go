package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waMsgTransport"
	"google.golang.org/protobuf/proto"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// The intake (T65 C2: durable before the provider is acknowledged). What Meta
// pushes over Lightspeed is turned into events and committed to the vault as
// s:in: rows inside messagix's frame handler: messagix sends the frame's
// acknowledgement only after that handler returns, and the sync cursor moves
// only after it (PostHandlePublishResponse). A single loop then hands the rows
// to the session in order. A row whose chat is not known yet waits there, in
// the vault, for as long as it takes. A row goes only after the session has
// committed everything in it, so a stop at any point repeats a row and never
// loses one; the backend ignores a message id it has.
const (
	intakePrefix   = "s:in:"
	asidePrefix    = "s:aside:"
	intakeRowBytes = 200 << 10 // the events of one row; the vault takes 1.5 MB a batch
	intakeBytes    = 8 << 20   // the bound: at it nothing more is taken from Meta, nor acknowledged
	intakeRows     = 5000
)

type intakeRow struct {
	ThreadID string           `json:"thread"`
	Thread   *provider.Thread `json:"known,omitempty"` // as it was judged when the row was made
	Events   []provider.Event `json:"events"`
	At       int64            `json:"at"`
}

type held struct {
	name string
	row  intakeRow
	size int
}

func (p *Provider) loadIntake(rows map[string][]byte) {
	for name, value := range rows {
		if strings.HasPrefix(name, intakePrefix) {
			var r intakeRow
			if json.Unmarshal(value, &r) == nil {
				p.intake = append(p.intake, held{name, r, len(value)})
				p.intakeSize += len(value)
			}
		}
	}
	sort.Slice(p.intake, func(i, j int) bool { return p.intake[i].name < p.intake[j].name })
}

// Waiting implements provider.Provider.
func (p *Provider) Waiting() provider.Waiting {
	p.mu.Lock()
	defer p.mu.Unlock()
	w := provider.Waiting{Full: p.intakeFull(), Count: len(p.gaps)}
	for _, g := range p.gaps {
		if t := time.UnixMilli(g.At); w.Since.IsZero() || t.Before(w.Since) {
			w.Since = t
		}
	}
	if !p.reading.IsZero() && time.Since(p.reading) >= readingSlow {
		w.Count++ // a reading on that has not ended after 30 minutes
		if w.Since.IsZero() || p.reading.Before(w.Since) {
			w.Since = p.reading
		}
	}
	for _, h := range p.intake {
		w.Count += len(h.row.Events)
		if t := time.UnixMilli(h.row.At); w.Since.IsZero() || t.Before(w.Since) {
			w.Since = t
		}
	}
	return w
}

func (p *Provider) intakeFull() bool {
	return p.intakeSize >= p.intakeLimit || len(p.intake) >= intakeRows
}

// store commits events, of one thread a row, and puts them behind the rows already there.
func (p *Provider) keepEvents(ctx context.Context, events []threadEvent) bool {
	p.storing.Lock()
	defer p.storing.Unlock()
	for len(events) > 0 {
		p.mu.Lock()
		full := p.intakeFull()
		p.mu.Unlock()
		if full {
			return false
		}
		puts, rows, bytes := map[string][]byte{}, []held{}, 0
		for len(events) > 0 && bytes < intakeRowBytes {
			r := intakeRow{ThreadID: events[0].thread, At: time.Now().UnixMilli()}
			if t, ok := p.threadOf(r.ThreadID); ok && p.known(r.ThreadID) {
				r.Thread = &t
			}
			size := 0
			for len(events) > 0 && events[0].thread == r.ThreadID && (size == 0 || size+events[0].size <= intakeRowBytes) {
				r.Events = append(r.Events, events[0].ev)
				size += events[0].size
				events = events[1:]
			}
			value, err := json.Marshal(r)
			if err != nil {
				return false
			}
			p.mu.Lock()
			p.seq++
			name := fmt.Sprintf("%s%020d-%06d", intakePrefix, time.Now().UnixNano(), p.seq%1000000)
			p.mu.Unlock()
			puts[name] = value
			rows = append(rows, held{name, r, len(value)})
			bytes += len(value)
		}
		if p.vault.Commit(ctx, puts, nil) != nil {
			return false
		}
		p.mu.Lock()
		p.intake = append(p.intake, rows...)
		p.intakeSize += bytes
		p.notify()
		p.mu.Unlock()
	}
	return true
}

type threadEvent struct {
	thread string
	ev     provider.Event
	size   int
}

func (p *Provider) threadOf(id string) (provider.Thread, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.threads[id]
	return t, ok
}

// wanted is false for a thread that is already known not to be a direct chat
// with a person: nothing of it reaches the vault (criterion 13). Of a thread
// that is not known yet a message has to be kept until it is.
func (p *Provider) wanted(thread string) bool {
	t, ok := p.threadOf(thread)
	return !ok || !p.known(thread) || filter.Keep(t, p.self())
}

// took says whether the session took a message of this chat (its provider.TookRow marker; one that cannot
// be opened counts as there). Of such a chat that moved to requests or spam, edits and unsends still pass.
func (p *Provider) took(thread string) bool {
	h, ok := p.vault.(interface{ Has(name string) bool })
	return ok && h.Has(provider.TookRow(thread))
}

// wantedEvent is wanted, and for an edit or unsend also true of a chat the session took a message of.
func (p *Provider) wantedEvent(thread string, ev provider.Event) bool {
	return p.wanted(thread) || (ev.Kind == provider.EventEdit || ev.Kind == provider.EventUnsend) && p.took(thread)
}

// pending says whether events of this thread still wait in the intake.
func (p *Provider) pending(thread string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.intake {
		if h.row.ThreadID == thread {
			return true
		}
	}
	return false
}

// hand gives one event to the session, after the thread it belongs to.
func (p *Provider) hand(ctx context.Context, thread provider.Thread, ev provider.Event) bool {
	p.mu.Lock()
	same := p.told[thread.ID] == thread
	p.mu.Unlock()
	if !same {
		if !p.emit(ctx, provider.Event{Kind: provider.EventThread, Thread: &thread}) {
			return false
		}
		p.mu.Lock()
		p.told[thread.ID] = thread
		p.mu.Unlock()
	}
	return p.emit(ctx, ev)
}

// intakeLoop hands the rows over, oldest first, for as long as the connection lives.
func (p *Provider) intakeLoop(ctx context.Context) {
	p.looping.Lock()
	defer p.looping.Unlock()
	wait := 100 * time.Millisecond
	for ctx.Err() == nil {
		self := p.self()
		p.mu.Lock()
		changed := p.changed
		next := -1
		var thread provider.Thread
		for i := range p.intake {
			t, ok := p.judged(p.intake[i].row)
			if ok {
				next, thread = i, t
				break
			}
		}
		var row held
		var run []held
		var runThreads []provider.Thread
		if next >= 0 {
			row = p.intake[next]
			run, runThreads = p.historyRun(next, self)
		}
		p.mu.Unlock()
		if next < 0 {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		ok := true
		if self := p.self(); filter.Held(thread, self) {
			// An encrypted request: held, and the intake row goes in the same commit.
			ok = p.holdRequests(ctx, row.row.ThreadID, row.row.Events, []string{row.name})
		} else if !filter.Keep(thread, self) {
			// Its chat turned out to be anything else: the row goes, and nothing of it is handed over but the
			// edits and unsends of a chat the session took a message of.
			if p.took(thread.ID) {
				for _, ev := range row.row.Events {
					if ev.Kind == provider.EventEdit || ev.Kind == provider.EventUnsend {
						if ok = p.hand(ctx, thread, ev); !ok {
							break
						}
					}
				}
			}
			ok = ok && p.vault.Commit(ctx, nil, []string{row.name}) == nil
		} else if len(run) > 0 {
			// History only: these rows' chats go as one page, and the rows in one commit.
			names := make([]string, len(run))
			for i, h := range run {
				names[i] = h.name
			}
			ok = p.handPages(ctx, run, runThreads) && p.vault.Commit(ctx, nil, names) == nil
		} else {
			for _, ev := range row.row.Events {
				if ok = p.hand(ctx, thread, ev); !ok {
					break
				}
			}
			ok = ok && p.vault.Commit(ctx, nil, []string{row.name}) == nil
		}
		if ok {
			wait = 100 * time.Millisecond
			if len(run) == 0 {
				run = []held{row}
			}
			p.mu.Lock()
			for _, done := range run {
				for i := range p.intake {
					if p.intake[i].name == done.name {
						p.intake = append(p.intake[:i:i], p.intake[i+1:]...)
						p.intakeSize -= done.size
						break
					}
				}
			}
			p.mu.Unlock()
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

// pageItems is the most messages that go as one page of several chats (the session's delivery takes 100).
const pageItems = 100

func historyOnly(r intakeRow) bool {
	for _, ev := range r.Events {
		if ev.Kind != provider.EventHistoryPage || ev.Page == nil {
			return false
		}
	}
	return len(r.Events) > 0
}

// historyRun answers the rows from next on that go as one page: kept chats' history only, consecutive so the
// order holds, up to pageItems messages and intakeRowBytes, the first always; nil if next is not such a row.
// The caller holds p.mu.
func (p *Provider) historyRun(next int, self string) ([]held, []provider.Thread) {
	var run []held
	var threads []provider.Thread
	items, bytes := 0, 0
	for i := next; i < len(p.intake); i++ {
		h := p.intake[i]
		t, ok := p.judged(h.row)
		if !ok || filter.Held(t, self) || !filter.Keep(t, self) || !historyOnly(h.row) {
			break
		}
		n := 0
		for _, ev := range h.row.Events {
			n += len(ev.Page.Messages)
		}
		if len(run) > 0 && (items+n > pageItems || bytes+h.size > intakeRowBytes) {
			break
		}
		run, threads = append(run, h), append(threads, t)
		items, bytes = items+n, bytes+h.size
	}
	return run, threads
}

// handPages hands the rows' chats over, then one page whose messages carry their own chat.
func (p *Provider) handPages(ctx context.Context, run []held, threads []provider.Thread) bool {
	page := provider.HistoryPage{}
	ids := map[string]bool{}
	for i, h := range run {
		t := threads[i]
		ids[t.ID] = true
		p.mu.Lock()
		same := p.told[t.ID] == t
		p.mu.Unlock()
		if !same {
			if !p.emit(ctx, provider.Event{Kind: provider.EventThread, Thread: &t}) {
				return false
			}
			p.mu.Lock()
			p.told[t.ID] = t
			p.mu.Unlock()
		}
		for _, ev := range h.row.Events {
			for _, m := range ev.Page.Messages {
				m.ThreadID = t.ID
				page.Messages = append(page.Messages, m)
			}
			page.Lost += ev.Page.Lost
		}
	}
	if len(ids) == 1 {
		page.ThreadID = threads[0].ID
	}
	if len(page.Messages) == 0 && page.Lost == 0 {
		return true
	}
	return p.emit(ctx, provider.Event{Kind: provider.EventHistoryPage, Page: &page})
}

// judged answers the thread a row can be handed over with, or false while its chat is not known. The caller holds p.mu.
func (p *Provider) judged(r intakeRow) (provider.Thread, bool) {
	if t, ok := p.threads[r.ThreadID]; ok && isKnown(t) {
		return t, true
	}
	if r.Thread != nil {
		return *r.Thread, true
	}
	return provider.Thread{}, false
}

func isKnown(t provider.Thread) bool {
	return t.PeerKind != provider.PeerUnknown || t.Type != provider.ThreadOneToOne && t.Type != provider.ThreadEncryptedOverWAOneToOne
}

// aside is a message the adapter could not read at all, kept as Meta sent it.
type aside struct {
	Reason string `json:"reason"`
	Kind   string `json:"kind"`
	At     int64  `json:"at"`
	Thread string `json:"thread,omitempty"`
	ID     string `json:"id,omitempty"`
	Body   []byte `json:"body"`
}

// setAside keeps it in the vault, out of the way, where it is counted.
func (p *Provider) setAside(ctx context.Context, kind, thread, id string, body []byte) bool {
	name, row := asideRow(kind, thread, id, body)
	if r, ok := p.vault.(interface{ Room(more int) bool }); ok && !r.Room(len(row)) {
		return false // at the bound nothing is dropped: it is not taken, and Meta sends it again
	}
	return p.vault.Commit(ctx, map[string][]byte{name: row}, nil) == nil
}

func asideRow(kind, thread, id string, body []byte) (string, []byte) {
	row, _ := json.Marshal(aside{Reason: "malformed", Kind: kind, At: time.Now().UnixMilli(), Thread: thread, ID: id, Body: body})
	return asidePrefix + kind + ":" + thread + ":" + id, row
}

// unreadable is told what whatsmeow just decrypted, before it decodes it. Of what it cannot decode only a
// direct chat's would be set aside, with its chat (criterion 13, N7), and the plaintext names no chat
// (bufferedDecrypt passes no MessageInfo): nothing of it is kept. A transport carrying a sender key
// (Protocol.Ancillary.Skdm) is a group's, dropped as the group's messages are; any other is counted lost.
func (p *Provider) unreadable(plaintext []byte) (string, []byte, bool) {
	var transport waMsgTransport.MessageTransport
	if proto.Unmarshal(plaintext, &transport) == nil {
		if transport.GetPayload() == nil || transport.GetProtocol().GetAncillary().GetSkdm() != nil {
			return "", nil, false // keys only, or a group's
		}
		if transport.GetPayload().GetApplicationPayload().GetVersion() == waMsgTransport.FBMessageApplicationVersion {
			if app, err := transport.GetPayload().DecodeFB(); err == nil {
				if _, err := whatsmeow.DecodeFBApplication(app); err == nil {
					return "", nil, false
				}
			}
		}
	}
	go p.emit(p.alive(), provider.Event{Kind: provider.EventLost})
	return "", nil, false
}

// redeliver tries what an earlier version could not read once more (after a fix, on the next start).
func (p *Provider) redeliver(ctx context.Context, rows map[string][]byte) {
	for name, value := range rows {
		var a aside
		if !strings.HasPrefix(name, asidePrefix) || json.Unmarshal(value, &a) != nil {
			continue
		}
		events, ok := p.reread(a)
		if !ok || !p.keepEvents(ctx, events) {
			continue
		}
		_ = p.vault.Commit(ctx, nil, []string{name})
	}
}

// gap is a stretch of one chat that Meta has and Just Bloom does not: from
// after Until to before the message RefID. It is kept in s:gap:<thread>.
type gap struct {
	Until   int64  `json:"until"`
	Key     int64  `json:"key"`
	RefTime int64  `json:"refTime"`
	RefID   string `json:"refId"`
	At      int64  `json:"at"`
}

const gapPrefix = "s:gap:"

// keepGaps commits the open gaps before the messages that come after them, and the closed ones after.
func (p *Provider) keepGaps(ctx context.Context, gaps map[string]*gap, open bool) bool {
	puts, dels := map[string][]byte{}, []string{}
	p.mu.Lock()
	for id, g := range gaps {
		old := p.gaps[id]
		if open && g != nil {
			if old != nil {
				g.At = old.At
			}
			puts[gapPrefix+id], _ = json.Marshal(g)
		} else if !open && g == nil && old != nil {
			dels = append(dels, gapPrefix+id)
		}
	}
	p.mu.Unlock()
	if len(puts)+len(dels) == 0 {
		return true
	}
	if p.vault.Commit(ctx, puts, dels) != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, g := range gaps {
		if open && g != nil {
			p.gaps[id] = g
		} else if !open && g == nil {
			delete(p.gaps, id)
		}
	}
	if open {
		p.notify()
	}
	return true
}

// gapLoop asks Meta for what is missing, one page at a time, for as long as the connection lives.
// unknown: whether Meta answers this task for every kind of chat; an open gap is counted for the operator.
func (p *Provider) gapLoop(ctx context.Context) {
	wait := p.gapWait
	for ctx.Err() == nil {
		p.mu.Lock()
		changed, tasks := p.changed, p.tasks
		var next *gap
		for _, g := range p.gaps {
			if next == nil || g.At < next.At {
				next = g
			}
		}
		p.mu.Unlock()
		if next == nil || tasks == nil {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		p.noteFetch(*next)
		tbl, err := tasks.ExecuteTasks(ctx, &socket.FetchMessagesTask{ThreadKey: next.Key, Direction: 0, ReferenceTimestampMs: next.RefTime, ReferenceMessageId: next.RefID, SyncGroup: 1})
		moved := false
		p.tellTable(SeenGap, tbl)
		if err == nil && tbl != nil && p.take(ctx, tbl) {
			p.mu.Lock()
			after := p.gaps[idOf(next.Key)]
			moved = after == nil || after.RefID != next.RefID
			p.mu.Unlock()
		}
		if moved {
			wait = p.gapWait
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		if !moved {
			wait = min(wait*2, 30*time.Minute)
		}
	}
}

func idOf(key int64) string { return strconv.FormatInt(key, 10) }

func (p *Provider) loadGaps(rows map[string][]byte) {
	for name, value := range rows {
		if id, ok := strings.CutPrefix(name, gapPrefix); ok {
			var g gap
			if json.Unmarshal(value, &g) == nil {
				p.gaps[id] = &g
			}
		}
	}
}
