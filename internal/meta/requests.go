package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Held requests (T120 "Message requests", edge cases 7.2). What Meta sends of
// an encrypted message request is not sent again, so it waits in the vault,
// one event a row (s:req:<thread>:...), shown to nobody, until she accepts the
// request: then it goes into the intake like anything else. When the chat
// becomes spam or something else, or is deleted, it is deleted. It has limits
// of its own, outside the waiting bound, so a stranger cannot stop the account
// or push out what another one wrote; what goes by a limit is counted in
// requestsDropped, kept in the vault (s:reqDropped) until the heartbeat lands.
const (
	requestPrefix    = "s:req:"
	requestsDropped  = "s:reqDropped"
	requestAge       = 30 * 24 * time.Hour
	requestRows      = 1000
	requestBytes     = 2 << 20
	requestChatRows  = 100
	requestChatBytes = 256 << 10
)

type request struct {
	name string
	row  intakeRow
	size int
}

func (p *Provider) loadRequests(rows map[string][]byte) {
	for name, value := range rows {
		if strings.HasPrefix(name, requestPrefix) {
			var r intakeRow
			if json.Unmarshal(value, &r) == nil {
				p.requests = append(p.requests, request{name, r, len(value)})
			}
		}
	}
	sortRequests(p.requests)
	_ = json.Unmarshal(rows[requestsDropped], &p.dropped)
	// The limits run at every start, whether or not the session then connects.
	p.holdRequests(context.Background(), "", nil, nil)
}

func sortRequests(rs []request) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].row.At != rs[j].row.At {
			return rs[i].row.At < rs[j].row.At
		}
		return rs[i].name < rs[j].name
	})
}

// held says whether a thread's events are held as an encrypted request.
func (p *Provider) held(thread string) bool {
	t, ok := p.threadOf(thread)
	return ok && p.known(thread) && filter.Held(t, p.self())
}

// holdRequests commits events of one held thread, one a row, together with
// the deletion of dels (the intake row they came from) and of what the limits
// push out, in one commit. With no events it only applies the limits.
func (p *Provider) holdRequests(ctx context.Context, thread string, events []provider.Event, dels []string) bool {
	p.storing.Lock()
	defer p.storing.Unlock()
	p.mu.Lock()
	all := append([]request(nil), p.requests...)
	now := time.Now()
	for _, ev := range events {
		p.seq++
		r := intakeRow{ThreadID: thread, Events: []provider.Event{ev}, At: now.UnixMilli()}
		value, err := json.Marshal(r)
		if err != nil {
			p.mu.Unlock()
			return false
		}
		all = append(all, request{fmt.Sprintf("%s%s:%020d-%06d", requestPrefix, thread, now.UnixNano(), p.seq%1000000), r, len(value)})
	}
	dropped := p.dropped
	p.mu.Unlock()
	kept, gone := trimRequests(all, now)
	puts := map[string][]byte{}
	for _, r := range all[len(all)-len(events):] {
		if !gone[r.name] {
			puts[r.name], _ = json.Marshal(r.row)
		}
	}
	for name := range gone {
		if !isNew(name, all[len(all)-len(events):]) {
			dels = append(dels, name)
		}
	}
	if len(gone) > 0 {
		puts[requestsDropped], _ = json.Marshal(dropped + len(gone))
	}
	if len(puts)+len(dels) == 0 {
		return true
	}
	if p.vault.Commit(ctx, puts, dels) != nil {
		return false
	}
	p.mu.Lock()
	p.requests, p.dropped = kept, dropped+len(gone)
	p.mu.Unlock()
	return true
}

func isNew(name string, fresh []request) bool {
	for _, r := range fresh {
		if r.name == name {
			return true
		}
	}
	return false
}

// trimRequests applies the limits to rows sorted oldest first: 30 days; a
// chat's own oldest at its limit; at the account's, the oldest of the chat
// that holds most.
func trimRequests(all []request, now time.Time) ([]request, map[string]bool) {
	gone := map[string]bool{}
	type load struct{ rows, bytes int }
	chats, total := map[string]*load{}, load{}
	for _, r := range all {
		if now.Sub(time.UnixMilli(r.row.At)) > requestAge {
			gone[r.name] = true
			continue
		}
		c := chats[r.row.ThreadID]
		if c == nil {
			c = &load{}
			chats[r.row.ThreadID] = c
		}
		c.rows, c.bytes = c.rows+1, c.bytes+r.size
		total.rows, total.bytes = total.rows+1, total.bytes+r.size
	}
	drop := func(thread string) {
		for _, r := range all {
			if r.row.ThreadID == thread && !gone[r.name] {
				gone[r.name] = true
				chats[thread].rows, chats[thread].bytes = chats[thread].rows-1, chats[thread].bytes-r.size
				total.rows, total.bytes = total.rows-1, total.bytes-r.size
				return
			}
		}
	}
	for thread, c := range chats {
		for c.rows > requestChatRows || c.bytes > requestChatBytes {
			drop(thread)
		}
	}
	for total.rows > requestRows || total.bytes > requestBytes {
		most := ""
		for thread, c := range chats {
			if m := chats[most]; most == "" || c.rows > m.rows || c.rows == m.rows && (c.bytes > m.bytes || c.bytes == m.bytes && thread < most) {
				most = thread
			}
		}
		drop(most)
	}
	var kept []request
	for _, r := range all {
		if !gone[r.name] {
			kept = append(kept, r)
		}
	}
	return kept, gone
}

// settleRequests lets the held rows of an accepted chat go into the intake,
// in their order, and deletes those of a chat that became anything else or
// was deleted. Neither counts in requestsDropped.
func (p *Provider) settleRequests(ctx context.Context, deleted map[string]bool) bool {
	p.mu.Lock()
	threads := map[string][]request{}
	var order []string
	for _, r := range p.requests {
		if threads[r.row.ThreadID] == nil {
			order = append(order, r.row.ThreadID)
		}
		threads[r.row.ThreadID] = append(threads[r.row.ThreadID], r)
	}
	p.mu.Unlock()
	for _, thread := range order {
		rows := threads[thread]
		t, ok := p.threadOf(thread)
		accepted := ok && filter.Keep(t, p.self())
		if !accepted && !deleted[thread] && (!ok || !p.known(thread) || filter.Held(t, p.self())) {
			continue
		}
		var names []string
		var events []threadEvent
		for _, r := range rows {
			names = append(names, r.name)
			for _, ev := range r.row.Events {
				events = append(events, threadEvent{thread, ev, r.size})
			}
		}
		if accepted && !deleted[thread] && !p.keepEvents(ctx, events) {
			return false
		}
		// After the intake has them: a stop in between delivers them twice, and the backend has the id.
		if p.vault.Commit(ctx, nil, names) != nil {
			return false
		}
		p.mu.Lock()
		gone := map[string]bool{}
		for _, n := range names {
			gone[n] = true
		}
		kept := p.requests[:0:0]
		for _, r := range p.requests {
			if !gone[r.name] {
				kept = append(kept, r)
			}
		}
		p.requests = kept
		p.mu.Unlock()
	}
	return true
}

// RequestsDropped is how many held requests went by a limit and were not told yet.
func (p *Provider) RequestsDropped() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dropped
}

// RequestsLanded takes n off the count once a heartbeat that carried it landed.
func (p *Provider) RequestsLanded(ctx context.Context, n int) bool {
	p.storing.Lock()
	defer p.storing.Unlock()
	p.mu.Lock()
	left := max(p.dropped-n, 0)
	p.mu.Unlock()
	row, _ := json.Marshal(left)
	if p.vault.Commit(ctx, map[string][]byte{requestsDropped: row}, nil) != nil {
		return false
	}
	p.mu.Lock()
	p.dropped = max(p.dropped-n, 0)
	p.mu.Unlock()
	return true
}

// requestLoop applies the limits once a day, for as long as the connection lives.
func (p *Provider) requestLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
			p.holdRequests(ctx, "", nil, nil)
		}
	}
}

// threadKeys are the thread ids a Lightspeed key can name: its own, and the encrypted chat it maps to.
func (p *Provider) threadKeys(key int64) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []string{strconv.FormatInt(key, 10)}
	if jid, ok := p.hybrid[key]; ok && jid != key {
		out = append(out, strconv.FormatInt(jid, 10))
	}
	return out
}
