package meta

import (
	"strconv"

	"go.mau.fi/mautrix-meta/pkg/messagix/table"
)

// What the S2 proof asks to be told (T120 criterion 27): things this adapter
// receives anyway and does not pass on. It is a report only. Nothing here reads
// more from Meta, sends anything, or changes what the adapter does; with
// nobody listening it does nothing.

// What is reported. SeenInbox carries the account Meta's inbox page names; the three ways a Lightspeed message can come
// carry "<thread key>:<message id>".
const (
	SeenInbox       = "inbox"        // the inbox page was loaded
	SeenSocket      = "socket"       // messagix says its connection is up and synced (ConnectedEvent)
	SeenSocketAgain = "socket_again" // ... again, on the same client (ReconnectedEvent)
	SeenSocketDown  = "socket_down"  // messagix says its connection failed; it tries again by itself
	SeenE2EE        = "e2ee"         // whatsmeow says the encrypted connection is up
	SeenE2EEDown    = "e2ee_down"    // whatsmeow says it is down; what comes next comes on a new one
	SeenE2EERefused = "e2ee_refused" // whatsmeow says Meta does not take the device (401, 415, 418)
	SeenStop        = "stopped"      // Meta wants the connector to stop: the id is why, a fixed word
	SeenE2EEBan     = "e2ee_ban"     // whatsmeow says Meta has banned it for a while
	SeenLoad        = "load"         // a message in the inbox page of a new connection
	SeenPush        = "pushed"       // ... in what messagix hands over: a push, or the answer to its own sync
	SeenGap         = "gap"          // ... in the answer to this adapter's own fetch of a gap, or pushed as its answer
	SeenLive        = "live"         // something came on Lightspeed's own push stream, and is no answer to messagix's sync
)

// OnSeen sets who is told. It is called before the sign-in or the connection.
func (p *Provider) OnSeen(f func(what, id string)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = f
}

func (p *Provider) tellSeen(what, id string) {
	p.mu.Lock()
	f := p.seen
	p.mu.Unlock()
	if f != nil {
		f(what, id)
	}
}

// tellTable says which messages a table holds, before any of them is taken, and notes the ranges it gives.
func (p *Provider) tellTable(what string, tbl *table.LSTable) {
	if tbl == nil {
		return
	}
	p.noteRanges(tbl) // the reading on needs them, not only the S2 proof
	p.mu.Lock()
	f := p.seen
	p.mu.Unlock()
	if f == nil {
		return
	}
	for _, m := range tbl.LSUpsertMessage {
		// The bridge reads the answer to a gap's fetch from what is pushed, as a page of the chat (connector/backfill.go).
		way := what
		if what == SeenPush && p.ofAFetch(m.ThreadKey, m.TimestampMs) {
			way = SeenGap
		}
		f(way, strconv.FormatInt(m.ThreadKey, 10)+":"+m.MessageId)
	}
	for _, m := range tbl.LSInsertMessage {
		f(what, strconv.FormatInt(m.ThreadKey, 10)+":"+m.MessageId)
	}
}

// noteFetch notes the stretch of a chat that is asked for now.
func (p *Provider) noteFetch(g gap) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		return
	}
	if p.fetched == nil {
		p.fetched = map[int64]gap{}
	}
	p.fetched[g.Key] = g
}

func (p *Provider) ofAFetch(key, at int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.fetched[key]
	return ok && at > g.Until && at < g.RefTime
}

// setSynced: before messagix says that it is connected, what it hands over are the answers to its own sync requests.
func (p *Provider) setSynced(yes bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.synced = yes // the mark (reading.go) needs it too, not only the S2 proof
}

// tellLive tells of a table that came on the push stream. After Meta asked messagix to sync again, what comes may be
// that sync's answer: nothing on this connection is told of any more.
func (p *Provider) tellLive(tbl *table.LSTable) {
	for _, b := range tbl.GetLSExecuteFirstBlockForSyncTransactionV4() {
		if b.SyncStatus == table.SyncStatusResync {
			p.setSynced(false)
		}
	}
	p.mu.Lock()
	yes := p.synced
	p.mu.Unlock()
	if yes {
		p.tellSeen(SeenLive, "")
	}
}
