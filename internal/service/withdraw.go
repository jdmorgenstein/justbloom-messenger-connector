package service

import (
	"encoding/json"
	"strings"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
)

// unsent queues the unsend's delivery; every copy still held here goes in the same commit ("Never back").
func (sess *Session) unsent(thread, peer string, ids []string) bool {
	puts, dels, cursors, queue := sess.withdraw(thread, ids)
	if !sess.enqueueWith("0", map[string]any{"type": "deleted", "peerId": peer, "messageIds": ids}, cursors, puts, dels) {
		return false
	}
	sess.requeue(queue)
	return true
}

// withdraw finds every copy of unsent messages the connector still holds (T120 row 6, "Never back"):
// items of queued deliveries and of set-aside ones, and set-aside messages, its own and the adapter's
// (named <kind>:<thread>:<id>). It answers the rows to rewrite and to delete, the cursors of queued
// rows deleted whole (they move with the unsend instead), and the queue as it is after the commit
// (nil: the row is gone).
func (sess *Session) withdraw(thread string, ids []string) (puts map[string][]byte, dels []string, cursors map[string]int64, queue map[string]*queued) {
	gone := map[string]bool{}
	for _, id := range ids {
		gone[id] = true
		gone[normalize.RemoteID(thread, id)] = true
	}
	puts, cursors, queue = map[string][]byte{}, map[string]int64{}, map[string]*queued{}
	sess.mu.Lock()
	for name, q := range sess.queue {
		body, left, changed := strip(q.Body, gone)
		if !changed {
			continue
		}
		if left == 0 {
			dels = append(dels, name)
			queue[name] = nil
			for t, ms := range q.Cursors {
				cursors[t] = max(cursors[t], ms)
			}
			continue
		}
		next := queued{Body: body, Cursors: q.Cursors}
		row, _ := json.Marshal(next)
		puts[name] = row
		queue[name] = &next
	}
	sess.mu.Unlock()
	sess.asideMu.Lock()
	for name, a := range sess.aside {
		if named(name, thread, gone) {
			dels = append(dels, name)
			continue
		}
		var row asideRow
		if a.value == nil || json.Unmarshal(a.value, &row) != nil || row.Kind != kindDelivery || row.Queued == nil {
			continue
		}
		body, left, changed := strip(row.Queued.Body, gone)
		switch {
		case !changed:
		case left == 0:
			dels = append(dels, name)
		default:
			row.Queued = &queued{Body: body, Cursors: row.Queued.Cursors}
			puts[name], _ = json.Marshal(row)
		}
	}
	sess.asideMu.Unlock()
	return puts, dels, cursors, queue
}

// named says whether a set-aside row is one message's, <kind>:<thread>:<id>, of those unsent.
func named(name, thread string, gone map[string]bool) bool {
	rest, ok := strings.CutPrefix(name, asidePrefix)
	if !ok {
		return false
	}
	for id := range gone {
		if strings.HasSuffix(rest, ":"+thread+":"+id) {
			return true
		}
	}
	return false
}

// strip takes the unsent items out of a messages delivery: the body after, the items left, whether any went.
func strip(body json.RawMessage, gone map[string]bool) (json.RawMessage, int, bool) {
	var d map[string]json.RawMessage
	var kind string
	if json.Unmarshal(body, &d) != nil || json.Unmarshal(d["type"], &kind) != nil || kind != "messages" {
		return body, 0, false
	}
	var items []json.RawMessage
	if json.Unmarshal(d["items"], &items) != nil {
		return body, 0, false
	}
	kept := make([]json.RawMessage, 0, len(items))
	for _, raw := range items {
		var it struct {
			RemoteID string `json:"remoteId"`
		}
		if json.Unmarshal(raw, &it) == nil && gone[it.RemoteID] {
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) == len(items) {
		return body, len(items), false
	}
	d["items"], _ = json.Marshal(kept)
	out, err := json.Marshal(d)
	if err != nil {
		return body, len(items), false
	}
	return out, len(kept), true
}

// requeue applies what withdraw changed to the queue held in memory, once it is committed.
func (sess *Session) requeue(queue map[string]*queued) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for name, q := range queue {
		old, ok := sess.queue[name]
		if !ok {
			continue // delivered meanwhile
		}
		sess.queueSize -= len(old.Body)
		if q == nil {
			delete(sess.queue, name)
			continue
		}
		sess.queue[name] = *q
		sess.queueSize += len(q.Body)
	}
}
