package meta

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Asking Meta for one page of the inbox or the archive (T120 criterion 27, d2;
// "Reading the inbox on" of step 5 will use threadsTask). messagix keeps one
// position for each sync group and moves it before the page was taken, so the
// request and its position are the adapter's own. Until step 5 only the S2
// proof calls ReadOn; nothing in the connector does.

// threadRange is what Meta said of one folder's pages: from where the next one is asked.
type threadRange struct {
	time, key     int64
	more, loading bool
	named         bool // it says whose it is
}

// inboxParent is the inbox's place, which messagix asks for itself (messagix/socket.go, sendInitialThreadFetch).
const inboxParent = -1

// firstPage is the position messagix asks the first page from.
var firstPage = threadRange{time: 9999999999999, more: true}

// rangeWait is how long a range may come after the answer: the bridge waits for pushed ones too.
var rangeWait = 20 * time.Second

func threadsTask(parent int64, from threadRange, cursor string) *socket.FetchThreadsTask {
	return &socket.FetchThreadsTask{Cursor: cursor, ParentThreadKey: parent, ReferenceThreadKey: from.key, ReferenceActivityTimestamp: from.time, SyncGroup: 1}
}

var errNotTaken = errors.New("meta: a page was not committed")

// rangesOf reads the ranges of sync group 1 in a table, by the folder's place. A range with no place is the inbox's only
// when the table has none that names it: the library says that the three rows return the same, and an answer about
// another folder can carry one. One that is still loading is none.
func rangesOf(tbl *table.LSTable) map[int64]threadRange {
	out := map[int64]threadRange{}
	add := func(parent int64, r threadRange, named bool) {
		r.named = named
		if old, ok := out[parent]; !r.loading && (!ok || named && !old.named) {
			out[parent] = r
		}
	}
	for _, r := range tbl.LSUpsertSyncGroupThreadsRange {
		if r.SyncGroup != 1 {
			continue
		}
		v := threadRange{time: r.MinLastActivityTimestampMS, key: r.MinThreadKey, more: r.HasMoreBefore, loading: r.IsLoadingBefore}
		if r.ParentThreadKey == 0 {
			add(inboxParent, v, false)
		} else {
			add(r.ParentThreadKey, v, true)
		}
	}
	for _, r := range tbl.LSUpsertInboxThreadsRange {
		if r.SyncGroup == 1 {
			add(inboxParent, threadRange{time: r.MinLastActivityTimestampMs, key: r.MinThreadKey, more: r.HasMoreBefore, loading: r.IsLoadingBefore}, false)
		}
	}
	for _, r := range tbl.LSUpdateThreadsRangesV2 {
		// This one does not say whether there is more.
		v := threadRange{time: r.MinLastActivityTimestampMs, key: r.MinThreadKey, more: true, loading: r.IsLoadingBefore != 0}
		if r.FolderName == "inbox" {
			add(inboxParent, v, false)
		} else if r.ParentThreadKey != 0 {
			add(r.ParentThreadKey, v, false)
		}
	}
	return out
}

// folderRow is a chat's row in a table: its folder's name and place.
type folderRow struct {
	name        string
	parent, key int64
}

func folderRows(tbl *table.LSTable) (out []folderRow) {
	for _, t := range tbl.LSDeleteThenInsertThread {
		out = append(out, folderRow{t.FolderName, t.ParentThreadKey, t.ThreadKey})
	}
	for _, t := range tbl.LSUpdateOrInsertThread {
		out = append(out, folderRow{t.FolderName, t.ParentThreadKey, t.ThreadKey})
	}
	for _, t := range tbl.LSVerifyThreadExists {
		out = append(out, folderRow{t.FolderName, t.ParentThreadKey, t.ThreadKey})
	}
	return
}

// noteRanges keeps, in memory, the latest range of each folder and the place of each folder Meta named. The library
// knows no place but the inbox's: the archive's is learned from a chat in it, or from a range with its name.
func (p *Provider) noteRanges(tbl *table.LSTable) {
	ranges := rangesOf(tbl)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ranges == nil {
		p.ranges = map[int64]threadRange{}
	}
	if p.parents == nil {
		p.parents = map[string]int64{}
	}
	for _, t := range append(folderRows(tbl), named(tbl)...) {
		if t.name != "" && t.parent != 0 {
			p.parents[t.name] = t.parent
		}
	}
	for parent, r := range ranges {
		if old, ok := p.ranges[parent]; ok && old.named && !r.named {
			continue // it neither replaces nor ends one that says whose it is
		}
		if !p.archiving || parent != inboxParent {
			p.ranges[parent] = r
		}
	}
}

func named(tbl *table.LSTable) (out []folderRow) {
	for _, r := range tbl.LSUpdateThreadsRangesV2 {
		out = append(out, folderRow{name: r.FolderName, parent: r.ParentThreadKey})
	}
	return
}

// ReadOn asks Meta once for a page: of the archive its first one, of the inbox the one after what the connection
// brought. What comes is taken like anything Meta sends. It answers what came of it and repeats nothing.
func (p *Provider) ReadOn(ctx context.Context, folder provider.Folder) (out provider.Reading, err error) {
	parent, from := int64(inboxParent), firstPage
	p.mu.Lock()
	tasks := p.tasks
	if r, ok := p.ranges[inboxParent]; ok && folder == provider.FolderInbox {
		from = r
	}
	if folder == provider.FolderArchive {
		parent = p.parents["archived"]
	}
	p.mu.Unlock()
	switch {
	case tasks == nil:
		return out, provider.ErrUnreachable
	case folder == provider.FolderArchive && (parent == 0 || parent == inboxParent):
		out.NoPlace = true
		return out, nil
	case !from.more:
		out.NoMore = true
		return out, nil
	}
	out.Asked, out.First = true, from == firstPage && folder == provider.FolderInbox
	a, err := p.readPage(ctx, parent, from)
	out.Failed, out.Chats, out.Range, out.Pushed = a.failed, len(a.chats), a.ok, a.pushed
	if err != nil || a.failed {
		return out, err
	}
	out.Answered = out.Range || out.Chats > 0
	return out, nil
}

// page is what came of asking one page of a folder: its range (ok false when none came, or the task failed), whether
// that range was pushed after the answer, and the chats of the folder it brought.
type page struct {
	r          threadRange
	ok, pushed bool
	failed     bool
	chats      []int64
}

// readPage asks Meta for one page of the folder at parent, from a position, and takes what comes like anything Meta
// sends. A page that was not committed answers errNotTaken: it is asked for again before the next one.
func (p *Provider) readPage(ctx context.Context, parent int64, from threadRange) (out page, err error) {
	name := "inbox"
	if parent != inboxParent {
		name = "archived"
	}
	p.mu.Lock()
	tasks, client := p.tasks, p.client
	p.archiving = parent != inboxParent
	before, had := p.ranges[parent]
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.archiving = false
		p.mu.Unlock()
	}()
	if tasks == nil {
		return out, provider.ErrUnreachable
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute+rangeWait)
	defer cancel()
	cursor := ""
	if client != nil {
		cursor = client.GetCursor(1)
	}
	tbl, err := tasks.ExecuteTasks(ctx, threadsTask(parent, from, cursor))
	if err != nil || tbl == nil {
		return out, stopError(err)
	}
	if failedTask(tbl) {
		out.failed = true
		return out, nil
	}
	for _, t := range folderRows(tbl) {
		if t.name == name || t.parent == parent {
			out.chats = append(out.chats, t.key)
		}
	}
	out.r, out.ok = rangesOf(tbl)[parent]
	p.tellTable(SeenPush, tbl)
	if !p.take(p.alive(), tbl) || !p.activityGaps(p.alive(), tbl) {
		return out, errNotTaken // what it brought is in no vault: it was not answered
	}
	for end := time.Now().Add(rangeWait); !out.ok && time.Now().Before(end) && ctx.Err() == nil; time.Sleep(rangeWait / 100) {
		p.mu.Lock()
		// Only one whose position moved back is an answer to this. Any other may have been pushed for any reason.
		r, ok := p.ranges[parent]
		out.pushed = ok && (!had || r != before) && (r.time < from.time || r.time == from.time && r.key != from.key)
		out.ok, out.r = out.pushed, r
		p.mu.Unlock()
	}
	return out, nil
}

// folderReading is one folder's reading on (T120 step 5, "Reading the inbox on"): from where its next page is asked,
// the chats it has, and whether it ended.
type folderReading struct {
	from   threadRange
	chats  map[int64]bool
	sameAt time.Time // when a page asked from `from` first answered `from` again, bringing no chat the reading did not have
	ended  bool
}

func newFolderReading(from threadRange) *folderReading {
	return &folderReading{from: from, chats: map[int64]bool{}}
}

// answer takes one page's answer: the folder's range (ok false when there was none, or it came with a failed task)
// and the chats it brought. The reading ends at a range more than an hour older than the mark (0 is no time), at one
// that says there is nothing before, or when the page asked from a range answers that range twice, at least a minute
// apart, and neither answer brought a chat the reading did not have. A range still loading is none, and no range
// ends nothing.
func (r *folderReading) answer(got threadRange, ok bool, chats []int64, mark, now time.Time) bool {
	fresh := false
	for _, k := range chats {
		if !r.chats[k] {
			r.chats[k], fresh = true, true
		}
	}
	if r.ended || !ok || got.loading {
		return r.ended
	}
	switch {
	case !got.more:
		r.ended = true
	case got.time != 0 && got.time < mark.Add(-time.Hour).UnixMilli():
		r.ended = true
	case got.time == r.from.time && got.key == r.from.key:
		switch {
		case fresh:
			r.sameAt = time.Time{} // that answer does not count
		case r.sameAt.IsZero():
			r.sameAt = now
		case now.Sub(r.sameAt) >= time.Minute:
			r.ended = true
		}
	default:
		r.from, r.sameAt = got, time.Time{}
	}
	return r.ended
}

// The reading on itself (T120.md, "Reading the inbox on"): after every start and full reconnect, the inbox from what
// the connection brought, then the archive from its first page, one page a second. Then the mark moves to the start
// of the connection.

const (
	markRow    = "s:mark"    // the time up to which every direct chat was read; the live start at first
	archiveRow = "s:archive" // the archive's place, and whether it was once read back to the live start
)

type archiveState struct {
	Place    int64 `json:"place"`
	ReadBack bool  `json:"readBack"`
}

// pageGap is the time between two pages: one request a second.
var pageGap = time.Second

// readingSlow is how long a reading may go on before it counts as one in waiting.
const readingSlow = 30 * time.Minute

// loadReading takes the mark and the archive's place from the vault. A mark that cannot be opened is none.
func (p *Provider) loadReading(rows map[string][]byte) {
	var mark time.Time
	if json.Unmarshal(rows[markRow], &mark) == nil {
		p.mark = mark
	}
	var a archiveState
	if json.Unmarshal(rows[archiveRow], &a) == nil && a.Place != 0 && a.Place != inboxParent {
		if p.parents == nil {
			p.parents = map[string]int64{}
		}
		p.parents["archived"], p.archiveKept, p.archiveRead = a.Place, a.Place, a.ReadBack
	}
}

// markNow is the mark, or the live start when there is none or it is older (a mark that cannot be opened counts as
// the live start).
func (p *Provider) markNow() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mark.Before(p.liveStart) {
		return p.liveStart
	}
	return p.mark
}

// ArchiveUnread says that Meta has not named the archive, or that it was not yet read back to the live start.
func (p *Provider) ArchiveUnread() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.parents["archived"] == 0 || !p.archiveRead
}

// readOn is what runs after every start and full reconnect: the reading, then the mark following what is pushed.
func (p *Provider) readOn(ctx context.Context, start time.Time) {
	if p.readingLoop(ctx, start) {
		for sleep(ctx, markEvery) {
			p.markStep(ctx)
		}
	}
}

// readingLoop reads the inbox on, then the archive once Meta has named it, and moves the mark to start once both
// readings ended (every page they brought is committed by then). It answers whether the mark is at start.
func (p *Provider) readingLoop(ctx context.Context, start time.Time) bool {
	p.mu.Lock()
	p.reading = start
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.reading = time.Time{}
		p.mu.Unlock()
	}()
	// Until the connector has the live start, the reading waits.
	for p.markNow().IsZero() {
		if !sleep(ctx, pageGap) {
			return false
		}
	}
	p.mu.Lock()
	from, ok := p.ranges[inboxParent]
	p.mu.Unlock()
	if !ok {
		from = firstPage
	}
	if !p.readFolder(ctx, inboxParent, from, p.markNow()) {
		return false
	}
	p.mu.Lock()
	place, kept, readBack, live := p.parents["archived"], p.archiveKept, p.archiveRead, p.liveStart
	p.mu.Unlock()
	if place != 0 && place != inboxParent {
		if place != kept && p.keepArchive(ctx, archiveState{Place: place, ReadBack: readBack && place == kept}) {
			readBack = readBack && place == kept
		}
		mark := p.markNow()
		if !readBack {
			mark = live // until it has once been read back to the live start, every reading goes that far
		}
		if !p.readFolder(ctx, place, firstPage, mark) {
			return false
		}
		if !readBack {
			p.keepArchive(ctx, archiveState{Place: place, ReadBack: true})
		}
	}
	// Not committed: the next connection reads on again.
	return p.moveMark(ctx, start) || !p.markNow().Before(start)
}

// markEvery is how often the mark may be committed after the reading ended.
var markEvery = 10 * time.Minute

// metaTime is the latest time Meta gives in a table: of a message, or of a chat's activity.
func metaTime(tbl *table.LSTable) (ms int64) {
	for _, m := range tbl.LSInsertMessage {
		ms = max(ms, m.TimestampMs)
	}
	for _, m := range tbl.LSUpsertMessage {
		ms = max(ms, m.TimestampMs)
	}
	for _, t := range tbl.LSDeleteThenInsertThread {
		ms = max(ms, t.LastActivityTimestampMs)
	}
	for _, t := range tbl.LSUpdateOrInsertThread {
		ms = max(ms, t.LastActivityTimestampMs)
	}
	return
}

// notePush (under p.mu) takes a committed push: one on Lightspeed's own push stream gives the mark its next place, at
// Meta's latest time in it and no later than when it came. The first committed after messagix's own reconnect lets
// the mark move again.
func (p *Provider) notePush(tbl *table.LSTable, received time.Time, stream bool, seq int) {
	if seq == p.reconnects {
		p.catchingUp = false
	}
	if ms := metaTime(tbl); stream && ms > 0 {
		at := time.UnixMilli(ms)
		if received.Before(at) {
			at = received
		}
		if at.After(p.pushAt) {
			p.pushAt = at
		}
	}
}

// markStep moves the mark to the latest committed push, while nothing pushed is uncommitted and no reconnect of
// messagix's own is catching up.
func (p *Provider) markStep(ctx context.Context) {
	p.mu.Lock()
	at, still := p.pushAt, p.uncommitted > 0 || p.catchingUp
	p.mu.Unlock()
	if !still && ctx.Err() == nil {
		p.moveMark(ctx, at)
	}
}

// readFolder reads one folder on from a position until its reading ends. It answers false when the connection ended.
func (p *Provider) readFolder(ctx context.Context, parent int64, from threadRange, mark time.Time) bool {
	// What the connection brought already reaches more than an hour past the mark: the reading ends as answer would,
	// with no page asked for (criterion 36 [O7]: a renewal asks for nothing before its own start).
	if !from.loading && from.time != 0 && from.time < mark.Add(-time.Hour).UnixMilli() {
		return true
	}
	r := newFolderReading(from)
	for {
		a, err := p.readPage(ctx, parent, r.from)
		switch {
		case errors.Is(err, errNotTaken):
			// Asked for again before the next one.
		case err != nil:
			return false
		case r.answer(a.r, a.ok && !a.failed, a.chats, mark, time.Now()):
			return true
		}
		if !sleep(ctx, pageGap) {
			return false
		}
	}
}

func (p *Provider) keepArchive(ctx context.Context, a archiveState) bool {
	raw, _ := json.Marshal(a)
	if p.vault.Commit(ctx, map[string][]byte{archiveRow: raw}, nil) != nil {
		return false
	}
	p.mu.Lock()
	p.archiveKept, p.archiveRead = a.Place, a.ReadBack
	p.mu.Unlock()
	return true
}

// moveMark moves the mark forward to at, never back. A mark not committed stays where it was.
func (p *Provider) moveMark(ctx context.Context, at time.Time) bool {
	if !at.After(p.markNow()) {
		return false
	}
	raw, _ := json.Marshal(at)
	if p.vault.Commit(ctx, map[string][]byte{markRow: raw}, nil) != nil {
		return false
	}
	p.mu.Lock()
	p.mark = at
	p.mu.Unlock()
	return true
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// failedTask says whether an answer came with a failed task: its ranges are none, and it closes no gap.
func failedTask(tbl *table.LSTable) bool {
	return len(tbl.LSHandleFailedTask)+len(tbl.LSIssueNewError)+len(tbl.LSHandleSyncFailure) > 0
}

// oldestUnknown is the time of the oldest message waiting in the intake for a chat that is not known, or zero. An
// unencrypted chat is known by the table its messages came in, so such a chat is in practice an encrypted one.
func (p *Provider) oldestUnknown() (at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.intake {
		if _, ok := p.judged(h.row); ok {
			continue
		}
		for _, ev := range h.row.Events {
			if m := ev.Message; m != nil && (at.IsZero() || m.SentAt.Before(at)) {
				at = m.SentAt
			}
		}
	}
	return at
}

// encryptedReadOn reads group 95 on, one page a second, while a message waits for an encrypted chat that is not
// known, back to that message's time ("Reading the inbox on"). It holds up neither the reading nor the mark.
func (p *Provider) encryptedReadOn(ctx context.Context) {
	covered := time.UnixMilli(1 << 62) // in this connection, every chat active since this time was listed
	wait := pageGap
	for ctx.Err() == nil {
		p.mu.Lock()
		changed, fetch, client := p.changed, p.moreThreads, p.client
		p.mu.Unlock()
		at := p.oldestUnknown()
		if at.IsZero() || !at.Before(covered) || fetch == nil && client == nil {
			select {
			case <-ctx.Done():
			case <-changed:
			}
			continue
		}
		if fetch == nil {
			fetch = client.FetchMoreThreads
		}
		// The store is where the page was asked from: chats active since then were on the pages before it.
		store, tbl, err := fetch(ctx, 95)
		switch {
		case err != nil:
			wait = min(wait*2, 30*time.Minute)
		case store == nil || tbl == nil:
			covered = time.Time{} // nothing more before
		case p.take(ctx, tbl):
			wait = pageGap
			if covered = time.UnixMilli(store.MinLastActivityTimestampMs); !store.HasMoreBefore {
				covered = time.Time{}
			}
		}
		if !sleep(ctx, wait) {
			return
		}
	}
}

// activityGaps opens a gap row for each unencrypted chat of ours on a reading-on page whose activity is newer than
// its cursor (without one, the live start) and whose messages did not come with the page: no range of it came.
// An open gap stays as it is; an encrypted chat's messages come over its own connection.
func (p *Provider) activityGaps(ctx context.Context, tbl *table.LSTable) bool {
	ranged := map[int64]bool{}
	for _, r := range tbl.LSInsertNewMessageRange {
		ranged[r.ThreadKey] = true
	}
	self := p.self()
	gaps := map[string]*gap{}
	for _, row := range tbl.LSDeleteThenInsertThread {
		id := idOf(row.ThreadKey)
		t, ok := p.threadOf(id)
		if ranged[row.ThreadKey] || !ok || t.Encrypted || !p.known(id) || !filter.Keep(t, self) {
			continue
		}
		p.mu.Lock()
		cursor, seen := p.cursors[id]
		if !seen && !p.liveStart.IsZero() {
			cursor, seen = p.liveStart, true
		}
		open := p.gaps[id] != nil
		p.mu.Unlock()
		if seen && !open && row.LastActivityTimestampMs > cursor.UnixMilli() {
			gaps[id] = &gap{Until: cursor.UnixMilli(), Key: row.ThreadKey, RefTime: row.LastActivityTimestampMs + 1, At: time.Now().UnixMilli()}
		}
	}
	return len(gaps) == 0 || p.keepGaps(ctx, gaps, true)
}
