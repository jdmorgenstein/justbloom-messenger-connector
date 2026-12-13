package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/signin"
)

// queued is a q: row: the delivery, and the chat cursors it moves.
type queued struct {
	Body    json.RawMessage  `json:"body"`
	Cursors map[string]int64 `json:"cursors,omitempty"`
}

// A delivery of history holds at most this much: the backend takes 900 KB and
// the vault 1.5 MB a batch, in which a row is base64 twice over.
const pageBytes, pageItemRoom = 300 << 10, 700

// imported is the s:import row: where the history import stands.
type imported struct {
	Done    int               `json:"done"`
	Total   int               `json:"total"`
	Before  map[string]string `json:"before,omitempty"`
	Read    map[string]bool   `json:"read,omitempty"`
	Started bool              `json:"started"`
	Ended   bool              `json:"ended"`
}

// Session is one Facebook account's session.
type Session struct {
	svc      *Service
	id       string
	token    string
	replaces string // "Sign in again" (T120 R2 [O7]): the session whose place this one shares until its DELETE
	vault    Vault
	prov     provider.Provider
	ctx      context.Context
	cancel   context.CancelFunc

	signMu  sync.Mutex // serialises the sign-in machine
	machine *signin.Machine
	waiting context.CancelFunc // a running approval wait

	mu          sync.Mutex
	account     *provider.Account
	threads     map[string]provider.Thread
	queue       map[string]queued
	queueSize   int
	clients     map[string]string // pending remote id -> the reply's request id
	unread      map[string]bool   // remote ids stored as "could not be read"
	cursors     map[string]time.Time
	liveStart   time.Time // s:live, from Just Bloom's answer to "ready"
	archiveTold int8      // the archiveUnread a heartbeat that landed told: 0 none yet, 1 no, 2 yes
	histStart   time.Time // s:hist, the history start from the same answer: the backup is read no further back
	imp         imported
	seq         int64
	up          bool
	idling      bool // the workspace is not active: closed until Just Bloom answers ok again (edge cases 7)
	accepted    bool // the backend took the account's first "ready"
	lastFull    time.Time
	lastLogin   []byte
	lastSeen    time.Time
	challenges  int
	ended       string // needs a person: signed_out, check_needed, blocked; kept in s:ended
	unreadable  bool   // l:login, a d: row, s:account or s:token could not be opened: signed_out until a renewal
	// prior is the account a renewal signs in again (edge cases 6.3): until its vault commit no row changes, nothing is
	// delivered or told, and another account is refused.
	prior     *provider.Account
	pump      chan struct{}
	reconnect chan struct{}
	paused    chan struct{} // a wait began
	wait      waiting       // until when no connect may be made
	importing bool
	ready     chan struct{} // closed once the account's first delivery is queued: no event is handled before it
	readyOnce sync.Once

	asideMu sync.Mutex
	aside   map[string]asideItem // what is set aside, by row name
	full    bool                 // no room to set the next item aside
	lost    int                  // messages the library dropped, not told to the operator yet
	beat    chan struct{}
}

// open makes a session over its vault.
func (s *Service) open(ctx context.Context, id, token, replaces string) (*Session, error) {
	opened, err := s.cfg.Open(ctx, id)
	if err != nil {
		return nil, err
	}
	v := &guarded{Vault: opened, moved: func() {}, wrote: func(map[string][]byte, []string) {}}
	rows, err := v.Load(ctx)
	if err != nil {
		return nil, err
	}
	v.seed(rows)
	prov, err := s.cfg.New(ctx, id, rows, v)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithCancel(context.Background())
	sess := &Session{svc: s, id: id, token: token, replaces: replaces, vault: v, prov: prov, ctx: sctx, cancel: cancel,
		threads: map[string]provider.Thread{}, queue: map[string]queued{}, clients: map[string]string{}, unread: map[string]bool{}, cursors: map[string]time.Time{},
		aside: map[string]asideItem{}, beat: make(chan struct{}, 1),
		pump: make(chan struct{}, 1), reconnect: make(chan struct{}, 1), paused: make(chan struct{}, 1), ready: make(chan struct{})}
	v.moved = func() {
		s.cfg.Log.Event("session_closed")
		sess.stop()
		go sess.prov.Close() // not here: a commit can come from inside the provider
	}
	v.wrote = sess.noteRows
	v.room = sess.asideRoom
	told := ""
	if u, ok := opened.(interface{ Unopened() []string }); ok {
		// A row that cannot be opened stops nothing else: it stays where it is, and is counted.
		for _, key := range u.Unopened() {
			sess.aside[unopenedPrefix+key] = asideItem{at: s.cfg.Now()}
			if signInRow(v, key) {
				sess.unreadable = true
			}
		}
	}
	for name, value := range rows {
		switch {
		case strings.HasPrefix(name, "q:"):
			var q queued
			if json.Unmarshal(value, &q) == nil {
				sess.queue[name] = q
				sess.queueSize += len(q.Body)
			} else {
				sess.aside[name] = asideItem{size: len(value), at: s.cfg.Now()} // kept where it is, and counted
			}
		case strings.HasPrefix(name, asidePrefix):
			sess.aside[name] = newAside(value)
		case strings.HasPrefix(name, "s:in:"):
			if !json.Valid(value) {
				sess.aside[name] = asideItem{size: len(value), at: s.cfg.Now()}
			}
		case name == "s:lost":
			_ = json.Unmarshal(value, &sess.lost)
		case name == "s:challenges":
			_ = json.Unmarshal(value, &sess.challenges)
		case name == "s:ended":
			sess.ended = string(value)
		case name == "s:told":
			told = string(value)
		case name == "s:live":
			var ms int64
			if json.Unmarshal(value, &ms) == nil && ms > 0 {
				sess.liveStart = time.UnixMilli(ms)
			}
		case name == "s:hist":
			var ms int64
			if json.Unmarshal(value, &ms) == nil && ms > 0 {
				sess.histStart = time.UnixMilli(ms)
			}
		case strings.HasPrefix(name, "c:"):
			var ms int64
			if json.Unmarshal(value, &ms) == nil {
				sess.cursors[name[2:]] = time.UnixMilli(ms)
			}
		case strings.HasPrefix(name, "s:pending:"):
			sess.clients[strings.TrimPrefix(name, "s:pending:")] = string(value)
		case strings.HasPrefix(name, "s:unread:"):
			sess.unread[strings.TrimPrefix(name, "s:unread:")] = true
		case name == "s:account":
			var a provider.Account
			if json.Unmarshal(value, &a) == nil {
				sess.account = &a
			}
		case name == "s:token":
			if token == "" {
				sess.token = string(value)
			}
		case name == waitRow:
			sess.wait = readWait(value, s.cfg.Now())
		case name == "s:accepted":
			sess.accepted = true
		case name == "s:import":
			_ = json.Unmarshal(value, &sess.imp)
		case name == "l:login":
			sess.lastLogin = value
		}
	}
	if sess.unreadable && sess.ended == "" {
		sess.ended = string(provider.StopSignedOut) // in memory only: the renewal replaces the rows
	}
	// A PUT (it has a token) over a vault that holds an account is a renewal in the account's own session and vault.
	renewing := token != "" && sess.account != nil
	if renewing {
		sess.prior, sess.account = sess.account, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A restore (no token) opens what the hosting Worker lists: it counted the places, a renewal and its old session as one.
	if s.sessions[id] != nil || token != "" && !s.room(replaces) {
		cancel()
		return nil, errors.New("service: no place for the session")
	}
	s.sessions[id] = sess
	if sess.account != nil {
		close(sess.ready)
	}
	go sess.events()
	go sess.deliveries()
	go sess.heartbeats()
	go sess.redeliveries()
	if sess.ended != "" && told != sess.ended && sess.token != "" && !renewing {
		go sess.tellEnded(sess.ended) // it may not have landed before the restart
	}
	return sess, nil
}

func (sess *Session) stop() { sess.cancel() }

func (sess *Session) stopped() bool { return sess.ctx.Err() != nil }

func (sess *Session) connected() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.up && sess.account != nil
}

// sleep waits, and answers false when the session stopped meanwhile.
func (sess *Session) sleep(d time.Duration) bool {
	select {
	case <-sess.ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// signOut signs the device out and stops the session; true only when the provider says Meta confirmed it.
// undelivered counts what goes with the vault: messages that were never delivered.
func (sess *Session) signOut(ctx context.Context) (confirmed bool, undelivered int) {
	sess.mu.Lock()
	signedIn := sess.account != nil
	for _, q := range sess.queue {
		var body struct {
			Items []json.RawMessage `json:"items"`
		}
		_ = json.Unmarshal(q.Body, &body)
		undelivered += len(body.Items)
	}
	undelivered += sess.lost
	sess.mu.Unlock()
	sess.asideMu.Lock()
	undelivered += len(sess.aside)
	sess.asideMu.Unlock()
	undelivered += sess.prov.Waiting().Count
	if !signedIn {
		sess.endWait()
		_ = sess.prov.CancelLogin(ctx)
	}
	ok, err := sess.prov.Logout(ctx)
	sess.stop()
	sess.prov.Close()
	sess.svc.cfg.Log.Event("sign_out")
	return err == nil && ok, undelivered
}

// ---------------------------------------------------------------- status (edge cases 7.1)

func (sess *Session) status() map[string]any {
	out := map[string]any{}
	sess.signMu.Lock()
	ans := signin.Answer{State: signin.StateReady}
	if sess.machine != nil {
		ans = sess.machine.Tick(sess.svc.cfg.Now())
	}
	sess.signMu.Unlock()
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out["state"] = string(ans.State)
	if ans.State == signin.StateReady && sess.ended != "" {
		out["state"] = sess.ended
	}
	if ans.Error != "" {
		out["error"] = ans.Error
	}
	if len(ans.Methods) > 0 {
		out["methods"] = ans.Methods
	}
	if ans.CodeKind != "" {
		out["codeKind"] = ans.CodeKind
	}
	if ans.AnotherWay {
		out["anotherWay"] = true
	}
	if ans.Captcha != nil {
		out["captcha"] = ans.Captcha
	}
	if ans.PINTriesLeft > 0 {
		out["pinTriesLeft"] = ans.PINTriesLeft
	}
	if sess.account != nil {
		out["account"] = sess.account
	}
	out["import"] = map[string]int{"chatsDone": sess.imp.Done, "chatsTotal": sess.imp.Total}
	if !sess.lastSeen.IsZero() {
		out["lastProviderAt"] = sess.lastSeen.UnixMilli()
	}
	return out
}

// ---------------------------------------------------------------- the sign-in

// step passes one accepted sign-in step on (edge cases 7.3).
func (sess *Session) step(st signin.Step) error {
	sess.signMu.Lock()
	defer sess.signMu.Unlock()
	if sess.machine == nil {
		return errors.New("service: not signing in")
	}
	before := sess.machine.State()
	action, err := sess.machine.Accept(st, sess.svc.cfg.Now())
	if err != nil {
		return err
	}
	sess.svc.cfg.Log.Reason("signin_step", string(st.Name))
	switch action.Kind {
	case signin.ActionLogin:
		if before == signin.StateWaitingApproval {
			sess.endWait()
		}
		step, err := sess.prov.Login(sess.ctx, action.Input)
		sess.apply(step, err)
	case signin.ActionPIN:
		res, err := sess.prov.History().SubmitPIN(sess.ctx, action.PIN)
		sess.machine.ApplyPIN(res, err, sess.svc.cfg.Now())
		if err == nil && res.Accepted {
			sess.mu.Lock()
			sess.imp = imported{Started: true, Before: map[string]string{}, Read: map[string]bool{}}
			imp := sess.imp
			sess.mu.Unlock()
			row, _ := json.Marshal(imp)
			_ = sess.vault.Commit(sess.ctx, map[string][]byte{"s:import": row}, nil)
			sess.startImport()
		}
	}
	return nil
}

// apply feeds a provider answer to the machine and acts on it. The caller holds signMu.
func (sess *Session) apply(step provider.LoginStep, err error) {
	ans := sess.machine.Apply(step, err, sess.svc.cfg.Now())
	var refused *provider.LoginError
	if errors.As(err, &refused) {
		// Several of Meta's answers close a sign-in with one code: the log says which it was.
		sess.svc.cfg.Log.Refusal(string(refused.Code), refused.Step)
	}
	switch {
	case ans.State == signin.StateClosed:
		if ans.Error == signin.CodeCheckNeeded || ans.Error == signin.CodeCheckUnsupported {
			sess.mu.Lock()
			sess.challenges++
			sess.mu.Unlock()
		}
		sess.svc.cfg.Log.Reason("signin_closed", string(ans.Error))
	case err == nil && step.Kind == provider.StepApproval:
		// Approval on another device: the provider blocks until it is approved, denied or cancelled.
		ctx, cancel := context.WithCancel(sess.ctx)
		sess.waiting = cancel
		go func() {
			next, err := sess.prov.Login(ctx, signin.WaitInput())
			sess.signMu.Lock()
			defer sess.signMu.Unlock()
			if ctx.Err() != nil {
				return // abandoned for another way, expired or closed
			}
			cancel()
			sess.waiting = nil
			sess.apply(next, err)
		}()
	case err == nil && step.Kind == provider.StepDone:
		sess.finish(step.Account)
	}
}

func (sess *Session) endWait() {
	if sess.waiting != nil {
		sess.waiting()
		sess.waiting = nil
	}
}

// tick ends a sign-in that waited too long (8.4): nothing is left running or signed in.
func (sess *Session) tick() {
	for sess.sleep(sess.svc.cfg.TickEvery) {
		sess.signMu.Lock()
		state := sess.machine.Tick(sess.svc.cfg.Now()).State
		if state == signin.StateClosed {
			sess.endWait()
		}
		sess.signMu.Unlock()
		if state == signin.StateClosed {
			_ = sess.prov.CancelLogin(sess.ctx)
			return
		}
		if state == signin.StateReady {
			return
		}
	}
}

// finish commits the login before anything else, connects (which commits the
// encryption device), and only then says connected (criterion 10). A failed
// commit, after three tries, or a failed connect signs the new device out.
func (sess *Session) finish(account provider.Account) {
	sess.mu.Lock()
	prior := sess.prior
	sess.mu.Unlock()
	// Before a renewal's vault commit nothing of the account changes (edge cases 6.3, 1): the new sign-in is only
	// closed. (Logout would delete the old sign-in's rows.)
	untouched := func(code signin.Code) {
		sess.prov.Close()
		sess.machine.Close(code)
		sess.svc.cfg.Log.Reason("signin_closed", string(code))
	}
	if prior != nil && prior.ID != account.ID {
		untouched(signin.CodeWrongAccount)
		return
	}
	fail := func(code signin.Code) {
		_, _ = sess.prov.Logout(context.WithoutCancel(sess.ctx))
		dels := []string{"s:account", "s:token", "l:login"}
		var puts map[string][]byte
		if state := map[signin.Code]string{signin.CodeCheckNeeded: "check_needed", signin.CodeBlocked: "blocked"}[code]; state != "" {
			// Kept with the deletes: should they not be taken, nothing connects after a restart (T65 C3).
			sess.mu.Lock()
			sess.ended = state
			sess.mu.Unlock()
			puts = map[string][]byte{"s:ended": []byte(state)}
		}
		if sess.vault.Commit(sess.ctx, puts, dels) != nil && puts != nil {
			go func() {
				for wait := 100 * time.Millisecond; sess.sleep(wait) && sess.vault.Commit(sess.ctx, puts, dels) != nil; wait = min(wait*2, 30*time.Second) {
				}
			}()
		}
		sess.machine.Close(code)
		sess.svc.cfg.Log.Reason("signin_closed", string(code))
	}
	acct, _ := json.Marshal(account)
	rows := map[string][]byte{"s:token": []byte(sess.token), "s:account": acct}
	if p, ok := sess.prov.(Persister); ok {
		login, err := p.SavedLogin()
		if err != nil && prior != nil {
			untouched(signin.CodeOther)
			return
		} else if err != nil {
			fail(signin.CodeOther)
			return
		}
		rows["l:login"] = login
	}
	// The vault commit (edge cases 6.3, 2): of a renewal too, which clears the needs-a-person state with it. From here on
	// an answer to the old token deletes nothing (forget).
	unlock := sess.svc.signInLock(sess.id)
	committed := sess.commit3(rows, "s:ended", "s:told")
	if committed {
		sess.mu.Lock()
		sess.ended, sess.unreadable = "", false
		sess.mu.Unlock()
	}
	unlock()
	if !committed && prior != nil {
		untouched(signin.CodeOther)
		return
	} else if !committed {
		fail(signin.CodeOther)
		return
	}
	sess.tellLive()
	if err := sess.prov.Connect(sess.ctx); err != nil {
		if limited(err) {
			sess.pause(0) // 8.4's wait, kept in s:wait
		}
		if code, ok := provider.LoginErrorCodeOf(err); ok {
			sess.svc.cfg.Log.Refusal(string(code), "connect")
		}
		fail(closeCode(err)) // what Meta asked for is not lost in "other"
		return
	}
	sess.mu.Lock()
	sess.account, sess.up = &account, true
	sess.lastFull, sess.lastSeen, sess.lastLogin = sess.svc.cfg.Now(), sess.svc.cfg.Now(), rows["l:login"]
	sess.mu.Unlock()
	if !sess.enqueue(map[string]any{"type": "state", "state": "ready", "account": account}, nil) {
		fail(signin.CodeOther)
		return
	}
	sess.readyOnce.Do(func() {
		select {
		case <-sess.ready:
		default:
			close(sess.ready)
		}
	})
	sess.mu.Lock()
	sess.prior = nil // the renewal's ready is queued: what waited goes now
	sess.mu.Unlock()
	sess.wake()
	backup := provider.ErrNoPINBackup // T120 R1: no PIN step, no call to the encrypted backup
	if sess.svc.cfg.PINStep {
		backup = sess.prov.History().HasBackup(sess.ctx)
	}
	sess.machine.Connected(backup, sess.svc.cfg.Now())
	sess.svc.cfg.Log.Event("ready")
	go sess.run()
}

func (sess *Session) commit3(rows map[string][]byte, dels ...string) bool {
	for i := 0; i < 3; i++ {
		if sess.vault.Commit(sess.ctx, rows, dels) == nil {
			return true
		}
		sess.svc.cfg.Log.Event("commit_failed")
	}
	return false
}

// signInRow is whether an unopened key is of l:login, a d: row, s:account or s:token ("A row that cannot be opened").
// The vault's key keeps its row's prefix letter, so a d: row is known without its name.
func signInRow(v *guarded, key string) bool {
	if strings.HasPrefix(key, "d:") { // store.Prefix
		return true
	}
	k, ok := v.Vault.(interface{ Key(string) (string, error) })
	if !ok {
		return false
	}
	for _, name := range []string{"l:login", "s:account", "s:token"} {
		if named, err := k.Key(name); err == nil && named == key {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- the connection (edge cases 6.3)

// needsPerson maps an error that no retry can fix.
func needsPerson(err error) string {
	code, ok := provider.LoginErrorCodeOf(err)
	if !ok {
		return ""
	}
	switch code {
	case provider.ErrCodeTokenInvalidated, provider.ErrCodeMissingCookies:
		return "signed_out"
	case provider.ErrCodeCheckpoint, provider.ErrCodeChallenge, provider.ErrCodeConsent, provider.ErrCodeReCaptcha, provider.ErrCodeTextCaptcha, provider.ErrCodePasswordResetRequired, provider.ErrCodeAccountRecovery:
		return "check_needed"
	case provider.ErrCodeAccountSuspended:
		return "blocked"
	}
	return ""
}

// closeCode is the sign-in's end for a connection that Meta refused right after it.
func closeCode(err error) signin.Code {
	switch state := needsPerson(err); state {
	case "check_needed":
		return signin.CodeCheckNeeded
	case "blocked":
		return signin.CodeBlocked
	}
	if code, ok := provider.LoginErrorCodeOf(err); ok && code == provider.ErrCodeRateLimited {
		return signin.CodeRateLimited
	}
	return signin.CodeOther
}

// run keeps a signed-in account connected. A drop is retried by itself with
// backoff; a sign-in is never answered by itself. Full reconnects are at
// least MinFullReconnect apart and one is forced every FullReconnect.
func (sess *Session) run() {
	cfg := sess.svc.cfg
	backoff := cfg.RetryMin
	for !sess.stopped() {
		sess.mu.Lock()
		up, ended := sess.up, sess.ended
		sess.mu.Unlock()
		if ended != "" {
			return
		}
		if !up {
			if !sess.waitOver() {
				return
			}
			if sess.isIdle() && !sess.ask() {
				return
			}
			sess.mu.Lock()
			cursors := make(map[string]time.Time, len(sess.cursors))
			for k, v := range sess.cursors {
				cursors[k] = v
			}
			sess.lastFull = cfg.Now()
			sess.mu.Unlock()
			sess.prov.Resume(cursors)
			sess.tellLive()
			if err := sess.prov.Connect(sess.ctx); err != nil {
				if state := needsPerson(err); state != "" {
					sess.end(state)
					return
				}
				if limited(err) {
					sess.pause(0)
					continue
				}
				cfg.Log.Event("reconnect")
				wait := backoff/2 + rand.N(backoff/2+1)
				backoff = min(backoff*2, cfg.RetryMax)
				if !sess.sleep(wait) {
					return
				}
				continue
			}
			backoff = cfg.RetryMin
			// A stop or a wait may have come while it connected: what it opened then is closed again.
			sess.mu.Lock()
			held := sess.ended != "" || time.UnixMilli(sess.wait.Until).After(cfg.Now())
			if !held {
				sess.up, sess.lastSeen = true, cfg.Now()
			}
			sess.mu.Unlock()
			if held || sess.stopped() {
				sess.prov.Close()
				continue
			}
		}
		sess.startImport()
		select {
		case <-sess.ctx.Done():
			return
		case <-sess.paused:
			continue
		case <-sess.reconnect:
			sess.mu.Lock()
			wait := cfg.MinFullReconnect - cfg.Now().Sub(sess.lastFull)
			sess.mu.Unlock()
			if wait > 0 && !sess.sleep(wait) {
				return
			}
		case <-time.After(cfg.FullReconnect + rand.N(cfg.FullReconnect/20+1)):
		}
		cfg.Log.Event("reconnect")
		sess.mu.Lock()
		sess.up = false
		sess.mu.Unlock()
		sess.prov.Close()
	}
}

// end stops the retries and tells the backend a person is needed (T65 C3).
func (sess *Session) end(state string) bool {
	sess.mu.Lock()
	already := sess.ended != ""
	sess.ended, sess.up = state, false
	if state == "check_needed" {
		sess.challenges++
	}
	sess.mu.Unlock()
	if already {
		return true
	}
	sess.svc.cfg.Log.Reason("needs_person", state)
	sess.prov.Close()
	go func() {
		if sess.keepEnded(state) {
			sess.tellEnded(state)
		}
	}()
	return true
}

// keepEnded commits the state, with the checks not told yet, until the vault takes it, so a restart
// neither connects nor loses a check. Nobody else says it a second time.
func (sess *Session) keepEnded(state string) bool {
	for wait := 100 * time.Millisecond; ; wait = min(wait*2, 30*time.Second) {
		sess.mu.Lock()
		n, _ := json.Marshal(sess.challenges)
		sess.mu.Unlock()
		if sess.vault.Commit(sess.ctx, map[string][]byte{"s:ended": []byte(state), "s:challenges": n}, nil) == nil {
			return true
		}
		sess.svc.cfg.Log.Event("commit_failed")
		if !sess.sleep(wait) {
			return false
		}
	}
}

// tellEnded posts a needs-a-person state past the queue, as the heartbeat is, until it lands (edge
// cases 7.2): it must not wait behind an item that cannot be delivered. s:told says it landed.
func (sess *Session) tellEnded(state string) {
	cfg := sess.svc.cfg
	body, _ := json.Marshal(map[string]any{"type": "state", "state": state})
	for backoff := cfg.DeliveryRetry; ; backoff = min(backoff*2, cfg.RetryMax) {
		code, err := sess.post("", body, map[string]string{"Content-Type": "application/json"})
		if err == nil && code == verdictAccepted {
			_ = sess.vault.Commit(sess.ctx, map[string][]byte{"s:told": []byte(state)}, nil)
			return
		}
		if err == nil && sess.refused(code) {
			return
		}
		if !sess.sleep(backoff/2 + rand.N(backoff/2+1)) {
			return
		}
	}
}

// idle closes the client of a workspace that is not active (edge cases 7): nothing in the vault is deleted, and
// run asks Just Bloom again by itself before it connects (ask), after the first ok.
func (sess *Session) idle() {
	sess.mu.Lock()
	was := sess.idling
	sess.idling, sess.up = true, false
	sess.mu.Unlock()
	if was {
		return
	}
	sess.svc.cfg.Log.Event("workspace_inactive")
	sess.prov.Close()
	select {
	case sess.paused <- struct{}{}:
	default:
	}
}

func (sess *Session) isIdle() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.idling
}

// over: Meta needs a person, or the session stopped. Nothing more is asked of Meta then.
func (sess *Session) over() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.ended != "" || sess.stopped()
}

// saveLogin commits l:login again when Meta changed a cookie or the native session (6.1).
func (sess *Session) saveLogin() {
	p, ok := sess.prov.(Persister)
	if !ok {
		return
	}
	login, err := p.SavedLogin()
	if err != nil {
		return
	}
	sess.mu.Lock()
	same := bytes.Equal(login, sess.lastLogin)
	sess.mu.Unlock()
	if !same && sess.vault.Commit(sess.ctx, map[string][]byte{"l:login": login}, nil) == nil {
		sess.mu.Lock()
		sess.lastLogin = login
		sess.mu.Unlock()
	}
}

// ---------------------------------------------------------------- events

func (sess *Session) events() {
	// Meta's first messages arrive while the account is still connecting. They wait, unacknowledged,
	// until the account is known and its "ready" is queued ahead of them.
	select {
	case <-sess.ctx.Done():
		return
	case <-sess.ready:
	}
	for {
		select {
		case <-sess.ctx.Done():
			return
		case ev := <-sess.prov.Events():
			ok := sess.handle(ev)
			// An event with no acknowledgement of its own is retried here until it is committed.
			for wait := 100 * time.Millisecond; !ok && ev.Ack == nil && sess.sleep(wait); wait = min(wait*2, 30*time.Second) {
				ok = sess.handle(ev)
			}
			if ev.Ack != nil {
				ev.Ack(ok)
			}
		}
	}
}

func (sess *Session) self() string {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.account == nil {
		return ""
	}
	return sess.account.ID
}

func (sess *Session) kept(thread string) (provider.Thread, bool) {
	sess.mu.Lock()
	t, ok := sess.threads[thread]
	sess.mu.Unlock()
	return t, ok && filter.Keep(t, sess.self())
}

// changes is kept, and also true of a chat that moved to requests or spam after a message of it was taken:
// its edits and unsends still pass, and nothing else of it (T120.md, "Message requests").
func (sess *Session) changes(thread string) (provider.Thread, bool) {
	t, keep := sess.kept(thread)
	return t, keep || t.ID != "" && sess.took(thread)
}

func (sess *Session) took(thread string) bool {
	h, ok := sess.vault.(interface{ Has(string) bool })
	return ok && h.Has(provider.TookRow(thread))
}

// marker is the chat's provider.TookRow, for the commit that takes a message of it, or nil once it is there.
func (sess *Session) marker(thread string) map[string][]byte {
	if sess.took(thread) {
		return nil
	}
	return map[string][]byte{provider.TookRow(thread): []byte("1")}
}

// handle answers whether everything the event carries is committed to the vault (or is nothing to keep).
func (sess *Session) handle(ev provider.Event) bool {
	sess.mu.Lock()
	sess.lastSeen = sess.svc.cfg.Now()
	sess.mu.Unlock()
	switch ev.Kind {
	case provider.EventThread:
		if ev.Thread != nil {
			sess.mu.Lock()
			sess.threads[ev.Thread.ID] = *ev.Thread
			sess.mu.Unlock()
		}
	case provider.EventMessage:
		if ev.Message != nil {
			return sess.message(*ev.Message)
		}
	case provider.EventHistoryPage:
		if ev.Page != nil {
			return sess.page(*ev.Page, nil)
		}
	case provider.EventEdit:
		if ev.Edit != nil {
			t, keep := sess.changes(ev.Edit.ThreadID)
			if body, edit := normalize.Edited(*ev.Edit); keep && edit {
				return sess.enqueue(map[string]any{"type": "edited", "peerId": t.PeerID, "messageId": ev.Edit.MessageID, "body": body}, nil)
			}
		}
	case provider.EventUnsend:
		if ev.Unsend != nil && len(ev.Unsend.MessageIDs) > 0 {
			if t, keep := sess.changes(ev.Unsend.ThreadID); keep {
				return sess.unsent(ev.Unsend.ThreadID, t.PeerID, ev.Unsend.MessageIDs)
			}
		}
	case provider.EventSent, provider.EventSendFailed:
		if ev.Send != nil {
			return sess.sendUpdate(ev.Kind, *ev.Send)
		}
	case provider.EventReconnect:
		select {
		case sess.reconnect <- struct{}{}:
		default:
		}
	case provider.EventWait:
		sess.pause(ev.Wait)
	case provider.EventLost:
		return sess.addLost(1)
	case provider.EventStopped:
		return sess.end(string(ev.Stop))
	}
	return true
}

func (sess *Session) message(m provider.Message) bool {
	if _, keep := sess.kept(m.ThreadID); !keep {
		return true
	}
	item, ok, err := sess.item(m)
	if errors.Is(err, errMediaRefused) {
		return sess.setAsideMessage(m) == nil
	} else if err != nil {
		return false
	} else if !ok {
		return true
	}
	remote := item.RemoteID
	sess.mu.Lock()
	placeholder := sess.unread[remote]
	sess.mu.Unlock()
	// Meta sent the message again and it can be read now: the backend puts it in place of the stored line, with no
	// "deleted", which would leave the hash that refuses it for ever (T120 step 6).
	if !sess.enqueueAt("0", map[string]any{"type": "messages", "historical": false, "items": []normalize.Item{item}}, map[string]int64{m.ThreadID: item.SentAt}, sess.marker(m.ThreadID)) {
		return false
	}
	switch {
	case m.Undecryptable && !placeholder:
		if sess.vault.Commit(sess.ctx, map[string][]byte{"s:unread:" + remote: []byte("1")}, nil) != nil {
			return false
		}
		sess.mu.Lock()
		sess.unread[remote] = true
		sess.mu.Unlock()
	case placeholder && !m.Undecryptable:
		_ = sess.vault.Commit(sess.ctx, nil, []string{"s:unread:" + remote})
		sess.mu.Lock()
		delete(sess.unread, remote)
		sess.mu.Unlock()
	}
	return true
}

// page queues a page of history, 100 items a delivery, with the import's progress in the last commit. A page
// with no chat of its own holds several chats: each message names its own.
func (sess *Session) page(p provider.HistoryPage, imp *imported) bool {
	if len(p.Unsent) > 0 && p.ThreadID != "" {
		// Unsends the backup shows: the backend keeps their hash, so they never come back (T120 step 6).
		if t, keep := sess.changes(p.ThreadID); keep && !sess.unsent(p.ThreadID, t.PeerID, p.Unsent) {
			return false
		}
	}
	var items []normalize.Item
	var chats []string // the chat of each item
	var unread []string
	for _, m := range p.Messages {
		if p.ThreadID != "" {
			m.ThreadID = p.ThreadID
		}
		if _, keep := sess.kept(m.ThreadID); !keep {
			continue
		}
		item, ok, err := sess.item(m)
		if errors.Is(err, errMediaRefused) {
			if sess.setAsideMessage(m) != nil {
				return false
			}
		} else if err != nil {
			return false
		} else if ok {
			items, chats = append(items, item), append(chats, m.ThreadID)
			if m.Undecryptable {
				unread = append(unread, item.RemoteID)
			}
		}
	}
	if p.Lost > 0 && !sess.addLost(p.Lost) {
		return false
	}
	for len(items) > 0 {
		n, size := 0, 0
		for n < len(items) && n < 100 && (n == 0 || size+len(items[n].Body)+pageItemRoom <= pageBytes) {
			size += len(items[n].Body) + pageItemRoom
			n++
		}
		var puts map[string][]byte
		for _, chat := range chats[:n] {
			for k, v := range sess.marker(chat) {
				if puts == nil {
					puts = map[string][]byte{}
				}
				puts[k] = v
			}
		}
		// The lines of what could not be read go with the first delivery: the message replaces its line when it is read.
		for _, remote := range unread {
			if puts == nil {
				puts = map[string][]byte{}
			}
			puts["s:unread:"+remote] = []byte("1")
		}
		if !sess.enqueueAt("1", map[string]any{"type": "messages", "historical": true, "items": items[:n]}, nil, puts) {
			return false
		}
		sess.mu.Lock()
		for _, remote := range unread {
			sess.unread[remote] = true
		}
		sess.mu.Unlock()
		unread = nil
		items, chats = items[n:], chats[n:]
	}
	if imp == nil {
		return true
	}
	row, _ := json.Marshal(imp)
	return sess.enqueueAt("1", map[string]any{"type": "state", "state": "ready", "import": map[string]int{"chatsDone": imp.Done, "chatsTotal": imp.Total}}, nil, map[string][]byte{"s:import": row})
}

// errMediaRefused: Just Bloom's own route says it will not take this recording. The message is set aside.
var errMediaRefused = errors.New("service: recording refused")

// item maps one message of a kept thread. A voice message is downloaded and
// uploaded first; a backend that cannot take it now is a retry, not a loss.
func (sess *Session) item(m provider.Message) (normalize.Item, bool, error) {
	t, _ := sess.kept(m.ThreadID)
	res, ok := normalize.Normalize(m, t)
	if !ok || res.Download == nil {
		return res.Item, ok, nil
	}
	data, mime, err := sess.prov.Download(sess.ctx, *res.Download)
	if errors.Is(err, provider.ErrMediaUnavailable) {
		sess.svc.cfg.Log.Event("voice_unavailable")
		return normalize.VoiceUnavailable(res), true, nil
	} else if err != nil {
		return normalize.Item{}, false, err
	}
	item, upload := normalize.WithVoice(res, data, mime)
	if !upload {
		return item, true, nil
	}
	code, err := sess.post("/media/"+item.Voice.SHA256, data, map[string]string{"Content-Type": item.Voice.MIME, "X-JustBloom-Message": item.RemoteID})
	switch {
	case err == nil && code == verdictAccepted:
		return item, true, nil
	case err == nil && sess.refused(code):
		return normalize.Item{}, false, errors.New("service: stopped by Just Bloom")
	case err == nil && (code == "invalid_media" || code == "too_large"):
		sess.svc.cfg.Log.Event("voice_refused")
		return normalize.Item{}, false, errMediaRefused
	}
	return normalize.Item{}, false, fmt.Errorf("media was not taken")
}

// pending remembers which reply a temporary id belongs to, across a restart.
func (sess *Session) pending(remote, client string) {
	sess.mu.Lock()
	sess.clients[remote] = client
	sess.mu.Unlock()
	_ = sess.vault.Commit(sess.ctx, map[string][]byte{"s:pending:" + remote: []byte(client)}, nil)
}

func (sess *Session) sendUpdate(kind provider.EventKind, u provider.SendUpdate) bool {
	remote := normalize.RemoteID(u.ThreadID, u.PendingID)
	client, known := "", false
	// The update can come before the reply to the hosting Worker has recorded the id.
	for i := 0; i < 20 && !known; i++ {
		sess.mu.Lock()
		client, known = sess.clients[remote]
		sess.mu.Unlock()
		if !known && !sess.sleep(50*time.Millisecond) {
			return false
		}
	}
	if !known {
		return true
	}
	d := map[string]any{"type": "sent", "clientId": client, "pendingId": remote, "finalId": normalize.RemoteID(u.ThreadID, u.FinalID)}
	if kind == provider.EventSendFailed {
		code := u.Code
		if code == "" {
			code = "failed"
		}
		d = map[string]any{"type": "send_failed", "clientId": client, "pendingId": remote, "code": code}
	}
	if !sess.enqueue(d, nil) {
		return false
	}
	_ = sess.vault.Commit(sess.ctx, nil, []string{"s:pending:" + remote})
	sess.mu.Lock()
	delete(sess.clients, remote)
	sess.mu.Unlock()
	return true
}

// ---------------------------------------------------------------- the history import (criterion 14)

func (sess *Session) startImport() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !sess.imp.Started || sess.imp.Ended || sess.importing {
		return
	}
	sess.importing = true
	go func() {
		sess.importHistory()
		sess.mu.Lock()
		sess.importing = false
		sess.mu.Unlock()
	}()
}

// liveWaiting says whether a live delivery is still queued: live goes first.
func (sess *Session) liveWaiting() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for name := range sess.queue {
		if strings.HasPrefix(name, "q:0") {
			return true
		}
	}
	return false
}

// importHistory reads the backup newest page first, one request at a time, at
// least HistoryGap apart, live messages always first. Where each chat stands
// is committed with its page, so a restart goes on from there.
func (sess *Session) importHistory() {
	cfg := sess.svc.cfg
	retry := func(wait *time.Duration, err error) bool {
		// What no retry fixes ends the session; a limit waits, kept in s:wait (step 3).
		if state := needsPerson(err); state != "" {
			sess.end(state)
			return false
		}
		if limited(err) {
			sess.pause(0)
			return !sess.over()
		}
		d := *wait
		*wait = min(*wait*2, cfg.RetryMax)
		return sess.sleep(d) && !sess.over()
	}
	wait := cfg.HistoryGap
	var threads []provider.Thread
	for {
		if !sess.waitOver() {
			return
		}
		var err error
		if threads, err = sess.prov.History().Threads(sess.ctx); err == nil {
			break
		} else if !retry(&wait, err) {
			return
		}
	}
	var chats []provider.Thread
	for _, t := range threads {
		sess.mu.Lock()
		sess.threads[t.ID] = t
		sess.mu.Unlock()
		if filter.Keep(t, sess.self()) {
			chats = append(chats, t)
		}
	}
	sess.mu.Lock()
	imp := imported{Started: true, Done: 0, Total: len(chats), Before: map[string]string{}, Read: map[string]bool{}}
	for k, v := range sess.imp.Before {
		imp.Before[k] = v
	}
	for k, v := range sess.imp.Read {
		imp.Read[k] = v
	}
	sess.mu.Unlock()
	last := time.Time{}
	for _, t := range chats {
		wait = cfg.HistoryGap
		for !imp.Read[t.ID] {
			for sess.liveWaiting() {
				if !sess.sleep(20 * time.Millisecond) {
					return
				}
			}
			if gap := cfg.HistoryGap - time.Since(last); gap > 0 && !sess.sleep(gap) {
				return
			}
			if !sess.waitOver() {
				return
			}
			p, err := sess.prov.History().FetchPage(sess.ctx, provider.PageRequest{ThreadID: t.ID, Before: imp.Before[t.ID], Count: provider.MaxPageSize})
			last = time.Now()
			if errors.Is(err, provider.ErrNotFound) {
				p, err = provider.HistoryPage{Done: true}, nil
			}
			if err != nil {
				if !retry(&wait, err) {
					return
				}
				continue
			}
			p.ThreadID = t.ID
			next := imp
			next.Before, next.Read = map[string]string{}, map[string]bool{}
			for k, v := range imp.Before {
				next.Before[k] = v
			}
			for k, v := range imp.Read {
				next.Read[k] = v
			}
			if p.Done {
				next.Read[t.ID] = true
				delete(next.Before, t.ID)
			} else {
				next.Before[t.ID] = p.Before
			}
			next.Done = 0
			for _, c := range chats {
				if next.Read[c.ID] {
					next.Done++
				}
			}
			if !sess.page(p, &next) {
				if !retry(&wait, nil) {
					return
				}
				continue
			}
			wait = cfg.HistoryGap
			imp = next
			sess.mu.Lock()
			sess.imp = imp
			sess.mu.Unlock()
			cfg.Log.Event("history_page")
		}
	}
	imp.Ended = true
	imp.Done = imp.Total
	row, _ := json.Marshal(imp)
	for !sess.stopped() {
		if sess.vault.Commit(sess.ctx, map[string][]byte{"s:import": row}, nil) == nil {
			break
		}
		sess.sleep(cfg.HistoryGap)
	}
	sess.mu.Lock()
	sess.imp = imp
	sess.mu.Unlock()
}

// ---------------------------------------------------------------- the queue

// wake has the deliveries look at the queue again.
func (sess *Session) wake() {
	select {
	case sess.pump <- struct{}{}:
	default:
	}
}

func (sess *Session) enqueue(delivery map[string]any, cursors map[string]int64) bool {
	return sess.enqueueAt("0", delivery, cursors, nil)
}

// enqueueAt commits a delivery (and extra rows) to the vault before anything
// else happens with it. Live deliveries ("0") sort before history ("1").
func (sess *Session) enqueueAt(lane string, delivery map[string]any, cursors map[string]int64, extra map[string][]byte) bool {
	return sess.enqueueWith(lane, delivery, cursors, extra, nil)
}

// enqueueWith is enqueueAt that also deletes rows, in the same commit.
func (sess *Session) enqueueWith(lane string, delivery map[string]any, cursors map[string]int64, extra map[string][]byte, dels []string) bool {
	body, err := json.Marshal(delivery)
	if err != nil {
		return false
	}
	q := queued{Body: body, Cursors: cursors}
	row, _ := json.Marshal(q)
	sess.mu.Lock()
	sess.seq++
	name := fmt.Sprintf("q:%s%020d-%06d", lane, time.Now().UnixNano(), sess.seq)
	sess.mu.Unlock()
	if body, _ := delivery["type"].(string); body == "messages" {
		sess.mu.Lock()
		full := sess.queueSize+len(q.Body) > sess.svc.cfg.QueueBytes
		sess.mu.Unlock()
		if full {
			sess.svc.cfg.Log.Event("intake_full")
			sess.setFull(true)
			return false // not committed, so not acknowledged: Meta keeps it
		}
	}
	puts := map[string][]byte{name: row}
	for k, v := range extra {
		puts[k] = v
	}
	if err := sess.vault.Commit(sess.ctx, puts, dels); err != nil {
		sess.svc.cfg.Log.Event("commit_failed")
		return false
	}
	sess.mu.Lock()
	sess.queue[name] = q
	sess.queueSize += len(q.Body)
	sess.mu.Unlock()
	select {
	case sess.pump <- struct{}{}:
	default:
	}
	return true
}

func (sess *Session) oldest() (string, queued) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	best := ""
	if sess.prior != nil {
		return best, queued{} // a renewal delivers nothing before its ready
	}
	for name := range sess.queue {
		if best == "" || name < best {
			best = name
		}
	}
	return best, sess.queue[best]
}

func (sess *Session) deliveries() {
	cfg := sess.svc.cfg
	backoff := cfg.DeliveryRetry
	for !sess.stopped() {
		name, q := sess.oldest()
		if name == "" {
			select {
			case <-sess.ctx.Done():
			case <-sess.pump:
			}
			continue
		}
		code, answer, err := sess.postAnswer("", q.Body, map[string]string{"Content-Type": "application/json"})
		if err != nil {
			code = ""
		}
		if sess.refused(code) {
			continue
		}
		switch code {
		case verdictAccepted:
			backoff = cfg.DeliveryRetry
			sess.delivered(name, q, answer)
		case "invalid_delivery", "too_large":
			// Only Just Bloom's own route answers these. A page is tried item by item; what it still
			// refuses is set aside (a 413 is our defect, not a malformed item), never dropped.
			cfg.Log.Event("delivery_refused")
			if sess.split(name, q) {
				continue
			}
			reason := reasonRefused
			if code == "too_large" {
				reason = reasonTooLarge
			}
			if err := sess.setAsideDelivery(name, q, reason); err != nil {
				cfg.Log.Event("delivery_retry")
				sess.sleep(backoff/2 + rand.N(backoff/2+1))
				backoff = min(backoff*2, cfg.RetryMax)
			} else {
				backoff = cfg.DeliveryRetry
			}
		default:
			// No answer, a 5xx, or anything that is not from Just Bloom's own route (a proxy's 400 or 404).
			cfg.Log.Event("delivery_retry")
			sess.sleep(backoff/2 + rand.N(backoff/2+1))
			backoff = min(backoff*2, cfg.RetryMax)
		}
	}
}

// refused acts on a verdict that stops the session (7.2), whatever post got it, and answers whether it was one.
func (sess *Session) refused(code string) bool {
	cfg := sess.svc.cfg
	switch code {
	case "delivery_host_generation":
		// Another container has the session now: this one stops and changes nothing.
		cfg.Log.Reason("delivery_refused", "authority_changed")
		sess.stop()
		sess.prov.Close()
	case "unknown_session", "not_found", "channel_off", "not_active", "authority_changed", "not_accepted", "wrong_account", "duplicate_account", "needs_renewal", "max_accounts":
		sess.mu.Lock()
		accepted := sess.accepted
		sess.mu.Unlock()
		cfg.Log.Reason("delivery_refused", "authority_changed")
		if !accepted {
			// The account was never taken (a duplicate, another account, the cap, a starter who lost
			// access): the new device is signed out (cases 7, 12.14).
			sess.signMu.Lock()
			if sess.machine != nil {
				sess.machine.Close(signin.CodeOther)
			}
			sess.signMu.Unlock()
			_, _ = sess.prov.Logout(context.WithoutCancel(sess.ctx))
		}
		sess.stop()
		sess.prov.Close()
		if code == "authority_changed" {
			sess.forget()
		}
	default:
		return false
	}
	return true
}

// forget deletes the sign-in (l:login and every d: row) of a starter who lost access (criterion 34); every
// row of the chats stays for a renewal to deliver. post has already checked that the answer was to this sign-in's token.
func (sess *Session) forget() {
	// A renewal may have committed its sign-in since post's check: only this sign-in's token's rows go (edge cases 6.3, 4).
	defer sess.svc.signInLock(sess.id)()
	sess.mu.Lock()
	token := sess.token
	sess.mu.Unlock()
	if rows, err := sess.vault.Load(context.WithoutCancel(sess.ctx)); err != nil || string(rows["s:token"]) != token {
		sess.svc.cfg.Log.Event("forget_skipped")
		return
	}
	dels := []string{"l:login"}
	if g, ok := sess.vault.(*guarded); ok {
		dels = append(dels, g.named("d:")...) // store.Prefix: the encryption device and its keys
	}
	for i := 0; i < 3; i++ {
		if sess.vault.Commit(context.WithoutCancel(sess.ctx), nil, dels) == nil {
			return
		}
		sess.svc.cfg.Log.Event("commit_failed")
	}
}

// split replaces a refused page by one delivery per item, so only the item the backend refuses is given up.
func (sess *Session) split(name string, q queued) bool {
	var body struct {
		Type       string            `json:"type"`
		Historical bool              `json:"historical"`
		Items      []json.RawMessage `json:"items"`
	}
	if json.Unmarshal(q.Body, &body) != nil || body.Type != "messages" || len(body.Items) < 2 {
		return false
	}
	puts, parts := map[string][]byte{}, map[string]queued{}
	for i, item := range body.Items {
		one, _ := json.Marshal(map[string]any{"type": body.Type, "historical": body.Historical, "items": []json.RawMessage{item}})
		part := queued{Body: one, Cursors: q.Cursors}
		key := fmt.Sprintf("%s.%03d", name, i)
		puts[key], _ = json.Marshal(part)
		parts[key] = part
	}
	if sess.vault.Commit(sess.ctx, puts, []string{name}) != nil {
		sess.sleep(200 * time.Millisecond)
		return true
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.queueSize -= len(q.Body)
	delete(sess.queue, name)
	for k, v := range parts {
		sess.queue[k] = v
		sess.queueSize += len(v.Body)
	}
	return true
}

// delivered removes the item and moves its chats' cursors in one commit; until that lands it is posted again.
// The answer to a "ready" carries the live start and the history start (T120 step 5): they are kept as s:live
// and s:hist in the same commit.
func (sess *Session) delivered(name string, q queued, answer []byte) {
	var body struct {
		Type    string          `json:"type"`
		State   string          `json:"state"`
		Account json.RawMessage `json:"account"`
	}
	_ = json.Unmarshal(q.Body, &body)
	puts := sess.cursorRows(q.Cursors)
	first := body.Type == "state" && body.State == "ready" && len(body.Account) > 0
	if first {
		puts["s:accepted"] = []byte("1")
	}
	var live, hist int64
	if body.Type == "state" && body.State == "ready" {
		live, hist = sess.startsOf(answer, puts)
	}
	if sess.vault.Commit(sess.ctx, puts, []string{name}) != nil {
		sess.svc.cfg.Log.Event("commit_failed")
		sess.sleep(200 * time.Millisecond)
		return
	}
	sess.gone(name, q)
	sess.newStarts(live, hist)
	if first {
		sess.mu.Lock()
		sess.accepted = true
		sess.mu.Unlock()
		sess.tell()
	}
}

// cursorRows are the c: rows a delivery moves forward.
func (sess *Session) cursorRows(cursors map[string]int64) map[string][]byte {
	puts := map[string][]byte{}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for thread, ms := range cursors {
		if time.UnixMilli(ms).After(sess.cursors[thread]) {
			puts["c:"+thread], _ = json.Marshal(ms)
		}
	}
	return puts
}

// gone takes a delivery that left the vault's queue out of memory.
// The provider learns the cursors that moved: a gap row closes only when nothing it brought is newer (T120 step 5).
func (sess *Session) gone(name string, q queued) {
	sess.mu.Lock()
	if old, ok := sess.queue[name]; ok {
		sess.queueSize -= len(old.Body)
		delete(sess.queue, name)
	}
	moved := map[string]time.Time{}
	for thread, ms := range q.Cursors {
		if t := time.UnixMilli(ms); t.After(sess.cursors[thread]) {
			sess.cursors[thread] = t
			moved[thread] = t
		}
	}
	if sess.queueSize < sess.svc.cfg.QueueBytes/2 {
		go sess.unfull()
	}
	prov := sess.prov
	sess.mu.Unlock()
	if len(moved) > 0 && prov != nil {
		prov.Resume(moved)
	}
}

// unfull: the queue has room again. Whether the set-aside store has is found when it is next needed.
func (sess *Session) unfull() {
	if !sess.asideFull(0) {
		sess.setFull(false)
	}
}

// post answers Just Bloom's own verdict code: the X-JustBloom-Delivery header
// its route (and the hosting Worker's fence) puts on every answer, together
// with a status that fits it. An answer without it came from something in
// between, and says nothing about the delivery: "".
func (sess *Session) post(sub string, body []byte, headers map[string]string) (string, error) {
	code, _, err := sess.postAnswer(sub, body, headers)
	return code, err
}

// startsOf puts the s:live and s:hist rows of the starts an answer of Just Bloom's carries that differ from those
// kept, and answers them (0: none new). The answers to "ready" and to a heartbeat carry them (edge cases 6.3).
func (sess *Session) startsOf(answer []byte, puts map[string][]byte) (live, hist int64) {
	var told struct {
		LiveStart    int64 `json:"liveStart"`
		HistoryStart int64 `json:"historyStart"`
	}
	if json.Unmarshal(answer, &told) != nil {
		return 0, 0
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if told.LiveStart > 0 && !sess.liveStart.Equal(time.UnixMilli(told.LiveStart)) {
		live = told.LiveStart
		puts["s:live"], _ = json.Marshal(live)
	}
	if told.HistoryStart > 0 && !sess.histStart.Equal(time.UnixMilli(told.HistoryStart)) {
		hist = told.HistoryStart
		puts["s:hist"], _ = json.Marshal(hist)
	}
	return live, hist
}

// newStarts takes the starts startsOf answered, once their rows are committed, and tells the provider.
func (sess *Session) newStarts(live, hist int64) {
	if live == 0 && hist == 0 {
		return
	}
	sess.mu.Lock()
	if live > 0 {
		sess.liveStart = time.UnixMilli(live)
	}
	if hist > 0 {
		sess.histStart = time.UnixMilli(hist)
	}
	sess.mu.Unlock()
	sess.tellLive()
}

// liveTeller is a provider that reads unencrypted chats with no cursor back to the live start (internal/meta).
type liveTeller interface{ LiveStart(time.Time) }

// historyTeller is a provider whose backup reading ends at the history start (internal/meta).
type historyTeller interface{ HistoryStart(time.Time) }

// tellLive gives the provider the live start and the history start, those Just Bloom has told.
func (sess *Session) tellLive() {
	sess.mu.Lock()
	t, h := sess.liveStart, sess.histStart
	sess.mu.Unlock()
	if l, ok := sess.prov.(liveTeller); ok && !t.IsZero() {
		l.LiveStart(t)
	}
	if l, ok := sess.prov.(historyTeller); ok && !h.IsZero() {
		l.HistoryStart(h)
	}
}

// postAnswer is post with the body of Just Bloom's answer (at most 4 KiB).
func (sess *Session) postAnswer(sub string, body []byte, headers map[string]string) (string, []byte, error) {
	req, err := http.NewRequestWithContext(sess.ctx, http.MethodPost, sess.svc.cfg.CRMOrigin+"/api/service/messenger/"+sess.id+sub, bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	sess.mu.Lock()
	token := sess.token
	sess.mu.Unlock()
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := sess.svc.cfg.HTTP.Do(req)
	if err != nil {
		return "", nil, err
	}
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	code := resp.Header.Get("X-JustBloom-Delivery")
	if status, ok := verdicts[code]; !ok || status != resp.StatusCode {
		return "", nil, nil
	}
	sess.mu.Lock()
	renewed := sess.token != token
	sess.mu.Unlock()
	if code == "authority_changed" && renewed {
		return "", nil, nil // an answer to the old token: the new sign-in is not the one that lost access (criterion 34)
	}
	if code == "workspace_inactive" {
		sess.idle()
	}
	return code, answer, nil
}

var verdicts = map[string]int{
	verdictAccepted: 200, "invalid_delivery": 400, "invalid_media": 400, "too_large": 413, "integrity_failed": 422,
	"unknown_session": 404, "not_found": 404, "channel_off": 404, "not_active": 409, "authority_changed": 409, "not_accepted": 409,
	"wrong_account": 409, "duplicate_account": 409, "needs_renewal": 409, "max_accounts": 409, "delivery_host_generation": 409,
	"unavailable": 503, "workspace_inactive": 409,
}
