package service

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// What cannot be delivered now is set aside, never dropped (T65 C2). A set-aside
// item is an s:aside: row of the vault: out of the live queue, so it blocks no
// chat, and kept until the backend takes it. It is counted to the operator in
// every heartbeat. It is tried again after every start (so after every fix that
// is released) and once a day. Setting an item aside and taking it off the queue
// is one commit: a stop leaves it in exactly one of the two places.
//
// The bound is AsideRows items or AsideBytes. At the bound nothing is dropped
// either: the item stays at the head of the live queue and is tried again with
// backoff, which holds everything behind it, and the operator is told it is
// full. Past QueueBytes of waiting deliveries no event is committed or
// acknowledged any more, so Meta keeps what follows.
const asidePrefix = "s:aside:"

// unopenedPrefix names, in the session only, a vault row that could not be opened: never a row name.
const unopenedPrefix = "\x00unopened:"

// Reasons an item is set aside.
const (
	reasonRefused   = "refused"   // Just Bloom's own route says it is malformed
	reasonTooLarge  = "too_large" // ... or too large: our defect, taken after a fix
	reasonMedia     = "media"     // ... or it does not take the recording
	kindDelivery    = "delivery"
	kindMessage     = "message"
	verdictAccepted = "ok"
)

var errAsideFull = errors.New("service: no room to set the item aside")

// asideRow is an s:aside: row (the adapter's rows have more kinds, which only it reads).
type asideRow struct {
	Reason  string            `json:"reason"`
	Kind    string            `json:"kind"`
	At      int64             `json:"at"`
	Queued  *queued           `json:"queued,omitempty"`
	Message *provider.Message `json:"message,omitempty"`
	Thread  *provider.Thread  `json:"thread,omitempty"`
}

type asideItem struct {
	size  int
	at    time.Time
	value []byte // this service's own rows, to offer them again; the adapter's are only counted here
}

// noteRows keeps the count of set-aside rows, whoever writes them: every commit of this session passes here.
func (sess *Session) noteRows(puts map[string][]byte, dels []string) {
	changed := false
	sess.asideMu.Lock()
	for name, value := range puts {
		if strings.HasPrefix(name, asidePrefix) {
			sess.aside[name] = newAside(value)
			changed = true
		}
	}
	for _, name := range dels {
		if _, ok := sess.aside[name]; ok {
			delete(sess.aside, name)
			changed = true
		}
	}
	sess.asideMu.Unlock()
	if changed {
		sess.tell()
		if len(dels) > 0 {
			sess.unfull()
		}
	}
}

func newAside(value []byte) asideItem {
	var head struct {
		At   int64  `json:"at"`
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(value, &head)
	a := asideItem{size: len(value), at: time.UnixMilli(head.At)}
	if head.Kind == kindDelivery || head.Kind == kindMessage {
		a.value = append([]byte(nil), value...)
	}
	return a
}

// tell asks for a heartbeat soon: the counts changed.
func (sess *Session) tell() {
	select {
	case sess.beat <- struct{}{}:
	default:
	}
}

func (sess *Session) asideFull(more int) bool {
	sess.asideMu.Lock()
	defer sess.asideMu.Unlock()
	size := more
	for _, a := range sess.aside {
		size += a.size
	}
	return len(sess.aside) >= sess.svc.cfg.AsideRows || size > sess.svc.cfg.AsideBytes
}

// asideRoom answers the provider: at the bound the operator is told, as for the session's own.
func (sess *Session) asideRoom(more int) bool {
	if sess.asideFull(more) {
		sess.setFull(true)
		sess.svc.cfg.Log.Event("set_aside_full")
		return false
	}
	return true
}

func (sess *Session) setFull(full bool) {
	sess.asideMu.Lock()
	changed := sess.full != full
	sess.full = full
	sess.asideMu.Unlock()
	if changed {
		sess.tell()
	}
}

// setAside commits the row, what it replaces and its cursors as one batch.
func (sess *Session) setAside(name string, row asideRow, cursors map[string]int64, dels []string) error {
	row.At = sess.svc.cfg.Now().UnixMilli()
	value, err := json.Marshal(row)
	if err != nil {
		return err
	}
	if sess.asideFull(len(value)) {
		sess.setFull(true)
		sess.svc.cfg.Log.Event("set_aside_full")
		return errAsideFull
	}
	puts := sess.cursorRows(cursors)
	puts[name] = value
	if row.Kind == kindMessage && row.Message != nil {
		for k, v := range sess.marker(row.Message.ThreadID) {
			puts[k] = v
		}
	}
	if err := sess.vault.Commit(sess.ctx, puts, dels); err != nil {
		return err
	}
	sess.setFull(false)
	sess.svc.cfg.Log.Event("set_aside")
	return nil
}

// setAsideDelivery moves one queued delivery out of the live queue.
func (sess *Session) setAsideDelivery(name string, q queued, reason string) error {
	// Named after the queue row, so doing it twice is doing it once.
	if err := sess.setAside(asidePrefix+name, asideRow{Reason: reason, Kind: kindDelivery, Queued: &q}, q.Cursors, []string{name}); err != nil {
		return err
	}
	sess.gone(name, q)
	return nil
}

// setAsideMessage keeps a message whose recording Just Bloom refused.
func (sess *Session) setAsideMessage(m provider.Message) error {
	t, _ := sess.kept(m.ThreadID)
	return sess.setAside(asidePrefix+"message:"+m.ThreadID+":"+m.ID, asideRow{Reason: reasonMedia, Kind: kindMessage, Message: &m, Thread: &t}, map[string]int64{m.ThreadID: m.SentAt.UnixMilli()}, nil)
}

// redeliveries offers what was set aside again: after the start, and once a day.
func (sess *Session) redeliveries() {
	for !sess.stopped() {
		sess.mu.Lock()
		accepted := sess.accepted && sess.prior == nil
		sess.mu.Unlock()
		if !accepted {
			if !sess.sleep(sess.svc.cfg.DeliveryRetry) {
				return
			}
			continue
		}
		sess.redeliver()
		if !sess.sleep(sess.svc.cfg.Redeliver) {
			return
		}
	}
}

func (sess *Session) redeliver() {
	rows := map[string][]byte{}
	sess.asideMu.Lock()
	for name, a := range sess.aside {
		if a.value != nil {
			rows[name] = a.value
		}
	}
	sess.asideMu.Unlock()
	for name, value := range rows {
		var a asideRow
		if json.Unmarshal(value, &a) != nil {
			continue
		}
		switch a.Kind {
		case kindDelivery:
			if a.Queued == nil {
				continue
			}
			code, err := sess.post("", a.Queued.Body, map[string]string{"Content-Type": "application/json"})
			if err == nil && sess.refused(code) {
				return
			}
			if err != nil || code != verdictAccepted {
				continue // it stays, and stays counted
			}
			if sess.vault.Commit(sess.ctx, nil, []string{name}) == nil {
				sess.svc.cfg.Log.Event("redelivered")
			}
		case kindMessage:
			if a.Message == nil || a.Thread == nil {
				continue
			}
			sess.mu.Lock()
			if _, ok := sess.threads[a.Thread.ID]; !ok {
				sess.threads[a.Thread.ID] = *a.Thread
			}
			sess.mu.Unlock()
			item, ok, err := sess.item(*a.Message)
			if err != nil || !ok {
				continue
			}
			if sess.enqueueAt("1", map[string]any{"type": "messages", "historical": true, "items": []any{item}}, nil, nil) && sess.vault.Commit(sess.ctx, nil, []string{name}) == nil {
				sess.svc.cfg.Log.Event("redelivered")
			}
		}
		if sess.stopped() {
			return
		}
	}
}

// addLost counts messages the library dropped before the connector could keep them.
func (sess *Session) addLost(n int) bool {
	sess.mu.Lock()
	next := sess.lost + n
	sess.mu.Unlock()
	row, _ := json.Marshal(next)
	if sess.vault.Commit(sess.ctx, map[string][]byte{"s:lost": row}, nil) != nil {
		return false
	}
	sess.mu.Lock()
	sess.lost = next
	sess.mu.Unlock()
	sess.svc.cfg.Log.Event("lost")
	sess.tell()
	return true
}

// intake is what the heartbeat tells the operator: numbers and times only.
func (sess *Session) intake() (map[string]any, int) {
	w := sess.prov.Waiting()
	sess.asideMu.Lock()
	set, oldest, full := len(sess.aside), time.Time{}, sess.full || w.Full
	for _, a := range sess.aside {
		if oldest.IsZero() || a.at.Before(oldest) {
			oldest = a.at
		}
	}
	sess.asideMu.Unlock()
	sess.mu.Lock()
	lost := sess.lost
	sess.mu.Unlock()
	out := map[string]any{"setAside": set, "waiting": w.Count, "lost": lost, "full": full}
	if !oldest.IsZero() && oldest.UnixMilli() > 0 {
		out["setAsideSince"] = oldest.UnixMilli()
	}
	if w.Count > 0 && !w.Since.IsZero() {
		out["waitingSince"] = w.Since.UnixMilli()
	}
	return out, lost
}

// heartbeat posts one directly: it must reach the operator when the queue itself is what stands still.
func (sess *Session) heartbeat() {
	if code, _ := sess.pulse(); code != "" {
		sess.refused(code) // whichever post gets a stop verdict first acts on it (7.2)
	}
}

// pulse posts a heartbeat and answers Just Bloom's verdict ("" for none); sent is false before the account was taken.
func (sess *Session) pulse() (code string, sent bool) {
	sess.mu.Lock()
	on, seen, n := sess.accepted && sess.account != nil, sess.lastSeen, sess.challenges
	sess.mu.Unlock()
	if !on {
		return "", false
	}
	sess.saveLogin()
	intake, lost := sess.intake()
	// Held requests a limit dropped (criterion 33): told until a heartbeat lands, then lowered in the vault.
	requests, _ := sess.prov.(interface {
		RequestsDropped() int
		RequestsLanded(context.Context, int) bool
	})
	dropped := 0
	if requests != nil {
		if dropped = requests.RequestsDropped(); dropped > 0 {
			intake["requestsDropped"] = dropped
		}
	}
	// Whether the archive is unread (edge cases 6.3): told once a change until a heartbeat lands.
	archive := int8(0)
	if a, ok := sess.prov.(interface{ ArchiveUnread() bool }); ok {
		archive = 1
		if a.ArchiveUnread() {
			archive = 2
		}
		sess.mu.Lock()
		if archive != sess.archiveTold {
			intake["archiveUnread"] = archive == 2
		}
		sess.mu.Unlock()
	}
	beat := map[string]any{"type": "heartbeat", "intake": intake}
	if !seen.IsZero() {
		beat["lastProviderAt"] = seen.UnixMilli()
	}
	if n > 0 {
		beat["challenges"] = n
	}
	body, _ := json.Marshal(beat)
	code, answer, err := sess.postAnswer("", body, map[string]string{"Content-Type": "application/json"})
	if err != nil || code != verdictAccepted {
		return code, true // the next one says it again
	}
	sess.mu.Lock()
	sess.archiveTold = archive
	sess.mu.Unlock()
	// The answer carries the live start, kept and told as the answer to "ready" is.
	starts := map[string][]byte{}
	if live, hist := sess.startsOf(answer, starts); len(starts) > 0 && sess.vault.Commit(context.WithoutCancel(sess.ctx), starts, nil) == nil {
		sess.newStarts(live, hist)
	}
	if dropped > 0 {
		requests.RequestsLanded(context.WithoutCancel(sess.ctx), dropped)
	}
	if lost == 0 && n == 0 {
		return code, true
	}
	sess.mu.Lock()
	puts := map[string][]byte{}
	if lost > 0 {
		puts["s:lost"], _ = json.Marshal(sess.lost - lost)
	}
	if n > 0 {
		puts["s:challenges"], _ = json.Marshal(sess.challenges - n)
	}
	sess.mu.Unlock()
	// Lowered once the vault took it: until then the next heartbeat says it again.
	if sess.vault.Commit(context.WithoutCancel(sess.ctx), puts, nil) == nil {
		sess.mu.Lock()
		sess.lost -= lost
		sess.challenges -= n
		sess.mu.Unlock()
	}
	return code, true
}

// ask: before a restored session connects to Facebook it asks Just Bloom with a heartbeat (T120.md,
// restore). It connects after ok or channel_off; with no answer of Just Bloom's own, unavailable or
// workspace_inactive it asks again after 1 to 30 minutes; after any other verdict it does not connect.
func (sess *Session) ask() bool {
	cfg := sess.svc.cfg
	for backoff := cfg.RetryMin; ; backoff = min(backoff*2, cfg.RetryMax) {
		code, sent := sess.pulse()
		switch {
		case !sent, code == verdictAccepted, code == "channel_off":
			sess.mu.Lock()
			sess.idling = false // the workspace is active again (edge cases 7)
			sess.mu.Unlock()
			return true
		case code != "" && code != "unavailable" && code != "workspace_inactive":
			cfg.Log.Reason("restore_refused", code)
			sess.refused(code)
			return false
		}
		if !sess.sleep(backoff/2 + rand.N(backoff/2+1)) {
			return false
		}
	}
}

func (sess *Session) heartbeats() {
	for {
		select {
		case <-sess.ctx.Done():
			return
		case <-time.After(sess.svc.cfg.Heartbeat):
		case <-sess.beat:
			// Many changes at once are one heartbeat.
			if !sess.sleep(sess.svc.cfg.HeartbeatSoon) {
				return
			}
			select {
			case <-sess.beat:
			default:
			}
		}
		sess.heartbeat()
	}
}
