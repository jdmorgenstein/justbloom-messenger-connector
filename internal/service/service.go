// Package service is the connector's HTTP service (T120 edge cases 7.1 and
// 7.2): the routes the hosting Worker calls, one session per Facebook account,
// the sign-in, the vault, the history import and deliveries to the backend.
//
// The order that keeps messages safe (edge cases 6.2, T65 C2): an item is
// committed to the vault as a q: row; only then is its event acknowledged to
// the provider (and so to Meta); it is posted; and after a 2xx it is removed
// in the same commit that moves its chat's cursor. Codes, passwords and PINs
// are passed once to the provider and are never kept, queued or logged.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/signin"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/vault"
)

// SessionsPerContainer is MESSENGER_SESSIONS_PER_CONTAINER (edge cases 10.3).
const SessionsPerContainer = 3

// Vault is one session's vault (internal/vault.Client in production).
type Vault interface {
	Load(ctx context.Context) (map[string][]byte, error)
	Commit(ctx context.Context, puts map[string][]byte, dels []string) error
}

// guarded is a session's vault that ends the session when the vault moved on
// to another container or was revoked (edge cases 6.1): nothing it holds can be committed any more.
type guarded struct {
	Vault
	moved func()
	wrote func(puts map[string][]byte, dels []string)
	room  func(more int) bool // room to set more bytes aside

	mu       sync.Mutex
	took     map[string]bool // the provider.TookRow markers in the vault, whoever committed them
	names    map[string]bool // every row name in the vault, whoever committed it
	unopened map[string]bool // the keys of the rows that could not be opened
}

func (g *guarded) Commit(ctx context.Context, puts map[string][]byte, dels []string) error {
	err := g.Vault.Commit(ctx, puts, dels)
	if errors.Is(err, vault.ErrConflict) {
		g.moved()
	} else if err == nil {
		g.note(puts, dels)
		g.wrote(puts, dels)
	}
	return err
}

// seed reads the markers of the loaded rows, and the keys of those that could not be opened.
func (g *guarded) seed(rows map[string][]byte) {
	g.note(rows, nil)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.unopened = map[string]bool{}
	if u, ok := g.Vault.(interface{ Unopened() []string }); ok {
		for _, key := range u.Unopened() {
			g.unopened[key] = true
		}
	}
}

func (g *guarded) note(puts map[string][]byte, dels []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.took == nil {
		g.took, g.names = map[string]bool{}, map[string]bool{}
	}
	for name := range puts {
		g.names[name] = true
		if strings.HasPrefix(name, provider.TookRow("")) {
			g.took[name] = true
		}
	}
	for _, name := range dels {
		delete(g.took, name)
		delete(g.names, name)
	}
}

// named lists the rows in the vault whose names start with prefix.
func (g *guarded) named(prefix string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for name := range g.names {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	return out
}

// Room tells the provider whether a row of more bytes can be set aside within the bound.
func (g *guarded) Room(more int) bool {
	return g.room == nil || g.room(more)
}

// Has answers for a provider.TookRow marker: in the vault, or among the rows that could not be opened.
func (g *guarded) Has(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.took[name] {
		return true
	}
	if k, ok := g.Vault.(interface{ Key(string) (string, error) }); ok && len(g.unopened) > 0 {
		key, err := k.Key(name)
		return err == nil && g.unopened[key]
	}
	return false
}

// Opener opens a session's vault.
type Opener func(ctx context.Context, session string) (Vault, error)

// Factory makes a session's provider over its vault rows.
type Factory func(ctx context.Context, session string, rows map[string][]byte, v Vault) (provider.Provider, error)

// Persister is a provider whose sign-in is kept in the vault's l:login row.
type Persister interface {
	SavedLogin() ([]byte, error)
}

// Config is the service's wiring. Zero durations take the edge cases' values.
type Config struct {
	AdminToken       string
	CRMOrigin        string
	HTTP             *http.Client
	Open             Opener
	New              Factory
	Log              *logx.Logger
	Now              func() time.Time
	RestoreJitter    time.Duration // at most this before a restored session connects (6.3)
	MinFullReconnect time.Duration // least time between full reconnects of one account
	FullReconnect    time.Duration // a full reconnect is forced this often, staggered
	RetryMin         time.Duration // backoff of a dropped connection
	RetryMax         time.Duration
	DeliveryRetry    time.Duration // first backoff of a delivery
	HistoryGap       time.Duration // least time between two history requests of one account
	Heartbeat        time.Duration
	TickEvery        time.Duration
	SendTimeout      time.Duration
	HeartbeatSoon    time.Duration // a heartbeat this long after a count changed
	Redeliver        time.Duration // how often what was set aside is offered again
	AsideRows        int           // the bound of what is set aside, in items and bytes
	AsideBytes       int
	QueueBytes       int // deliveries waiting past this are not taken, nor acknowledged
	// Admission lists the sessions the hosting Worker admitted to this pool
	// (state.internal /sessions). When set, /health answers its length, as the
	// Telegram connector does: the hosting Worker's readiness compares it with
	// its own list. Unset (tests, the proof), health counts what is in memory.
	Admission func(context.Context) ([]string, error)
	// PINStep offers the PIN step (step 4). Off in the first release (T120
	// R1): nothing calls the encrypted backup. Only tests of the kept code
	// (T194) turn it on.
	PINStep bool
}

func or(d *time.Duration, v time.Duration) {
	if *d == 0 {
		*d = v
	}
}

// Service holds every session in this container.
type Service struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[string]*Session
	signIns  sync.Map // session id -> *sync.Mutex: a sign-in's commit and a forget, one at a time (edge cases 6.3, 4)
}

// signInLock orders a sign-in's vault commit against the deletion of a sign-in, across the session's objects.
func (s *Service) signInLock(id string) func() {
	m, _ := s.signIns.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// New makes the service.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = logx.New(nil)
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	or(&cfg.MinFullReconnect, time.Hour)
	or(&cfg.FullReconnect, 20*time.Hour)
	or(&cfg.RetryMin, time.Minute)
	or(&cfg.RetryMax, 30*time.Minute)
	or(&cfg.DeliveryRetry, time.Second)
	or(&cfg.HistoryGap, time.Second)
	or(&cfg.Heartbeat, 10*time.Minute)
	or(&cfg.TickEvery, 5*time.Second)
	or(&cfg.SendTimeout, 14*time.Second)
	or(&cfg.HeartbeatSoon, min(10*time.Second, cfg.Heartbeat))
	or(&cfg.Redeliver, 24*time.Hour)
	for v, d := range map[*int]int{&cfg.AsideRows: 1000, &cfg.AsideBytes: 8 << 20, &cfg.QueueBytes: 64 << 20} {
		if *v == 0 {
			*v = d
		}
	}
	return &Service{cfg: cfg, sessions: map[string]*Session{}}
}

var sessionPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

// Admitted is the number of sessions this container holds.
func (s *Service) Admitted() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// room says whether a new sign-in has a place; the caller holds s.mu. A
// renewal the hosting Worker placed in its old session's place (T120 R2 [O7])
// shares that place while the old session is held and not already being
// replaced, as the hosting Worker counts it (messenger-hosting/pool.ts).
func (s *Service) room(replaces string) bool {
	places := 0
	for _, sess := range s.sessions {
		if sess.replaces == replaces && replaces != "" {
			return false // that session is already being replaced
		}
		if sess.replaces == "" || s.sessions[sess.replaces] == nil {
			places++
		}
	}
	return places < SessionsPerContainer || replaces != "" && s.sessions[replaces] != nil
}

func (s *Service) hasRoom(replaces string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.room(replaces)
}

func (s *Service) session(id string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

func (s *Service) drop(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

// ---------------------------------------------------------------- HTTP

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

// ServeHTTP answers the hosting Worker's routes, with the admin token only.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AdminToken == "" || r.Header.Get("Authorization") != "Bearer "+s.cfg.AdminToken {
		refuse(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.URL.Path == "/health" && r.Method == http.MethodGet {
		admitted := s.Admitted()
		if s.cfg.Admission != nil {
			ids, err := s.cfg.Admission(r.Context())
			if err != nil {
				refuse(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
			admitted = len(ids)
		}
		reply(w, http.StatusOK, map[string]any{"ok": true, "admitted": admitted})
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/sessions/")
	id, sub, _ := strings.Cut(rest, "/")
	if !ok || r.URL.RawQuery != "" || !sessionPattern.MatchString(id) {
		refuse(w, http.StatusNotFound, "not_found")
		return
	}
	sess := s.session(id)
	if sub == "" && r.Method == http.MethodPut {
		s.create(w, r, id, sess)
		return
	}
	if sub == "" && r.Method == http.MethodDelete {
		s.remove(w, r, id, sess)
		return
	}
	if sess == nil {
		refuse(w, http.StatusNotFound, "not_found")
		return
	}
	switch {
	case sub == "" && r.Method == http.MethodGet:
		reply(w, http.StatusOK, sess.status())
	case sub == "sign-in" && r.Method == http.MethodPost:
		s.signIn(w, r, sess)
	case sub == "web-session" && r.Method == http.MethodPost:
		s.webSession(w, r, sess)
	case sub == "messages" && r.Method == http.MethodPost:
		s.send(w, r, sess)
	default:
		refuse(w, http.StatusNotFound, "not_found")
	}
}

func readJSON(r *http.Request, limit int64, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return err
	}
	defer clear(body)
	if int64(len(body)) > limit {
		return errors.New("body too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

var tokenPattern = regexp.MustCompile(`^\w{64}$`)

func (s *Service) create(w http.ResponseWriter, r *http.Request, id string, existing *Session) {
	var body struct {
		DeliveryToken string `json:"deliveryToken"`
		Replaces      string `json:"replaces,omitempty"`
		Web           bool   `json:"web,omitempty"` // T368: the person signs in on facebook.com in the remote browser
	}
	if err := readJSON(r, 512, &body); err != nil || !tokenPattern.MatchString(body.DeliveryToken) || body.Replaces != "" && (!sessionPattern.MatchString(body.Replaces) || body.Replaces == id) {
		refuse(w, http.StatusBadRequest, "invalid")
		return
	}
	if existing != nil && (!existing.over() || existing.token == body.DeliveryToken) {
		reply(w, http.StatusOK, existing.status())
		return
	}
	if existing != nil {
		// A renewal (edge cases 6.3): the old object and client go; the same vault is opened for the new sign-in.
		s.drop(id)
		existing.stop()
		existing.prov.Close()
	}
	if !s.hasRoom(body.Replaces) {
		refuse(w, http.StatusServiceUnavailable, "pool_full")
		return
	}
	sess, err := s.open(r.Context(), id, body.DeliveryToken, body.Replaces)
	if err != nil {
		s.cfg.Log.Event("error")
		refuse(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	s.cfg.Log.Event("session_opened")
	sess.signMu.Lock()
	sess.machine = signin.New(s.cfg.Now())
	if _, web := sess.prov.(WebStarter); body.Web && web {
		// No Messenger Lite step is asked for: the remote browser's handoff is the sign-in's only step.
		sess.machine.Web(s.cfg.Now())
	} else {
		step, err := sess.prov.Login(sess.ctx, signin.StartInput())
		sess.apply(step, err)
	}
	sess.signMu.Unlock()
	go sess.tick()
	reply(w, http.StatusOK, sess.status())
}

func (s *Service) signIn(w http.ResponseWriter, r *http.Request, sess *Session) {
	var body struct {
		Step     signin.StepName `json:"step"`
		Username string          `json:"username,omitempty"`
		Password string          `json:"password,omitempty"`
		Method   provider.Method `json:"method,omitempty"`
		Code     string          `json:"code,omitempty"`
		PIN      string          `json:"pin,omitempty"`
	}
	if err := readJSON(r, 1024, &body); err != nil {
		refuse(w, http.StatusBadRequest, "invalid")
		return
	}
	err := sess.step(signin.Step{Name: body.Step, Username: body.Username, Password: body.Password, Method: body.Method, Code: body.Code, PIN: body.PIN})
	body.Username, body.Password, body.Code, body.PIN = "", "", "", ""
	var se *signin.StepError
	if errors.As(err, &se) {
		refuse(w, se.Status, string(se.Code))
		return
	} else if err != nil {
		refuse(w, http.StatusConflict, "wrong_step")
		return
	}
	reply(w, http.StatusOK, sess.status())
}

// WebStarter is a provider that signs in with a facebook.com session's cookies (T368, meta.Provider.StartWeb).
type WebStarter interface {
	StartWeb(ctx context.Context, cookies map[string]string) (provider.Account, error)
}

// webSession takes the remote browser's handoff (T368): the five facebook.com cookies, from the hosting
// Worker only. They go to StartWeb and then the same finish as a password sign-in (vault commit, connect,
// ready). Only a sign-in waiting for the browser takes them; the cookies are cleared and never logged.
func (s *Service) webSession(w http.ResponseWriter, r *http.Request, sess *Session) {
	var body struct {
		Cookies map[string]string `json:"cookies"`
	}
	defer func() { clear(body.Cookies) }()
	if err := readJSON(r, 4096, &body); err != nil || len(body.Cookies) == 0 {
		refuse(w, http.StatusBadRequest, "invalid")
		return
	}
	web, ok := sess.prov.(WebStarter)
	if !ok {
		refuse(w, http.StatusConflict, "wrong_step")
		return
	}
	sess.signMu.Lock()
	if sess.machine == nil || sess.machine.Tick(s.cfg.Now()).State != signin.StateWaitingBrowser {
		sess.signMu.Unlock()
		refuse(w, http.StatusConflict, "wrong_step")
		return
	}
	s.cfg.Log.Reason("signin_step", "web_session")
	account, err := web.StartWeb(sess.ctx, body.Cookies)
	if err == nil {
		sess.apply(provider.LoginStep{Kind: provider.StepDone, Account: account}, nil)
	} else {
		sess.apply(provider.LoginStep{}, err)
	}
	if sess.machine.WaitingBrowser() {
		// The browser is gone after a handoff: a sign-in that could not finish is closed, never left waiting.
		sess.machine.Close(signin.CodeUnreachable)
		s.cfg.Log.Reason("signin_closed", string(signin.CodeUnreachable))
	}
	sess.signMu.Unlock()
	reply(w, http.StatusOK, sess.status())
}

// remove signs the account out. remoteStopped is true only when the provider
// says Meta confirmed it; otherwise the screen shows MS69.
func (s *Service) remove(w http.ResponseWriter, r *http.Request, id string, sess *Session) {
	answer := map[string]any{"remoteStopped": false}
	if sess != nil {
		s.drop(id)
		answer["remoteStopped"], answer["undelivered"] = sess.signOut(context.WithoutCancel(r.Context()))
	}
	reply(w, http.StatusOK, answer)
}

var (
	peerPattern   = regexp.MustCompile(`^[0-9]{1,20}$`)
	clientPattern = regexp.MustCompile(`^[a-f0-9-]{36}$`)
)

func (s *Service) send(w http.ResponseWriter, r *http.Request, sess *Session) {
	var body struct {
		ClientID string `json:"clientId"`
		PeerID   string `json:"peerId"`
		Body     string `json:"body"`
	}
	if err := readJSON(r, 20000, &body); err != nil || !clientPattern.MatchString(body.ClientID) || !peerPattern.MatchString(body.PeerID) || body.Body == "" || len([]rune(body.Body)) > 2000 {
		refuse(w, http.StatusBadRequest, "invalid")
		return
	}
	if !sess.connected() {
		reply(w, http.StatusOK, map[string]string{"clientId": body.ClientID, "state": "failed"})
		return
	}
	// The send is not tied to the caller's connection: a caller that goes away never causes a second one.
	ctx, cancel := context.WithTimeout(sess.ctx, s.cfg.SendTimeout)
	defer cancel()
	res, err := sess.prov.Send(ctx, body.PeerID, body.Body)
	switch {
	case errors.Is(err, provider.ErrRejected):
		s.cfg.Log.Event("send")
		reply(w, http.StatusOK, map[string]string{"clientId": body.ClientID, "state": "failed"})
		return
	case err != nil:
		s.cfg.Log.Event("send_unknown")
		reply(w, http.StatusOK, map[string]string{"clientId": body.ClientID, "state": "unknown"})
		return
	}
	s.cfg.Log.Event("send")
	pending := normalize.RemoteID(res.ThreadID, res.MessageID)
	if !res.Final {
		sess.pending(pending, body.ClientID)
	}
	reply(w, http.StatusOK, map[string]string{"clientId": body.ClientID, "state": "accepted", "pendingId": pending})
}

// ---------------------------------------------------------------- restore and shutdown (edge cases 6.3)

// Restore brings back every admitted session from its vault, one at a time, each after a random 0 to RestoreJitter wait.
func (s *Service) Restore(ctx context.Context, ids []string) {
	for _, id := range ids {
		if !sessionPattern.MatchString(id) || s.session(id) != nil {
			continue
		}
		if s.cfg.RestoreJitter > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(rand.N(s.cfg.RestoreJitter)):
			}
		}
		sess, err := s.open(ctx, id, "", "")
		if err != nil {
			s.cfg.Log.Event("restore_failed")
			continue
		}
		if sess.unreadable {
			// Stays open and answers signed_out; it connects to nothing until a renewal (step 3).
			s.cfg.Log.Event("session_restored")
			continue
		}
		if sess.account == nil || sess.token == "" {
			// A sign-in that never finished: it is never started again by itself (case 12.9).
			sess.stop()
			s.drop(id)
			continue
		}
		s.cfg.Log.Event("session_restored")
		go func() {
			if sess.ask() {
				sess.run()
			}
		}()
	}
}

// Shutdown (SIGTERM) disconnects every session; the vault already holds every committed change.
func (s *Service) Shutdown() {
	s.mu.Lock()
	all := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		all = append(all, sess)
	}
	s.mu.Unlock()
	for _, sess := range all {
		sess.stop()
		sess.prov.Close()
	}
	s.cfg.Log.Event("shutdown")
}
