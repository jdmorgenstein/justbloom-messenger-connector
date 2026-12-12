package proof

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
)

// crm stands in for Just Bloom's backend. It answers the connector's
// deliveries and keeps counts. Message ids and people are kept only as hashes,
// in memory, and the person a reply goes to; a text is looked at for the
// proof's own test texts and the fixed lines, and then gone.
type crm struct {
	mu      sync.Mutex
	prefix  string
	token   string
	n       Report // only the counters below are used
	seen    map[[32]byte]bool
	voices  map[[32]byte]Voice // an uploaded file, until its item says which side sent it
	audio   int                // history recordings uploaded
	once    int
	in, out Voice
	oldest  int64
	finals  map[[32]byte][32]byte  // pending id -> final id
	gone    map[[32]byte]bool      // messages unsent, by their id without the thread
	marks   map[int]*mark          // test texts of this run, sent after they were asked for
	asked   map[int]time.Time      // ... and when
	people  map[[32]byte]time.Time // when anything of a person that was sent in this run first came
	bound   map[string]bool        // the people under test; nobody else's voice message, photo or number counts
	from    time.Time              // the run's start
	*texts
	intake  struct{ SetAside, Waiting, Lost, MostAside, MostWaiting int }
	full    bool
	beats   int
	beatAt  time.Time // the last heartbeat
	itemAt  time.Time // the last message
	content time.Time // when a voice message or a photo was asked for: only what was sent after it counts
	stopped string    // a state that needs a person

	numbers   [2]map[int]*numbered // what came during the restarts: encrypted, and not
	odd       int                  // ... in the wrong kind of chat
	slips     [2]map[int]bool      // ... that the owner mistyped
	elsewhere map[int]bool         // ... by their whole number, what came in the wrong kind of chat
}

// mark is one test text as it reached the backend.
type mark struct {
	times     int
	history   bool // the first time
	live      bool // any time
	sentAt    int64
	expiresAt int64
	plain     bool
	out       bool // sent by the tested account
	peerID    string
	id        [32]byte
	editedTo  int
	at        time.Time
}

type numbered struct {
	times   int
	history bool
	sentAt  int64
	at      time.Time
}

// slack is how far Facebook's clock and this Mac's may differ.
const slack = time.Minute

func newCRM(session, token string, t *texts) *crm {
	return &crm{prefix: "/api/service/messenger/" + session, token: token, seen: map[[32]byte]bool{}, voices: map[[32]byte]Voice{}, finals: map[[32]byte][32]byte{}, gone: map[[32]byte]bool{},
		marks: map[int]*mark{}, people: map[[32]byte]time.Time{}, asked: map[int]time.Time{}, bound: map[string]bool{}, from: time.Now(), texts: t, numbers: [2]map[int]*numbered{{}, {}}, slips: [2]map[int]bool{{}, {}}, elsewhere: map[int]bool{}}
}

func digest(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// messageID is a remote id without its thread.
func messageID(remote string) string {
	_, id, _ := strings.Cut(remote, ":")
	return id
}

func (c *crm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+c.token {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, normalize.VoiceLimit+1))
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer clear(body)
	sub := strings.TrimPrefix(r.URL.Path, c.prefix)
	w.Header().Set("X-JustBloom-Delivery", "ok")
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.HasPrefix(sub, "/media/") {
		v := Voice{Outcome: Seen, MIME: word(r.Header.Get("Content-Type")), Bytes: len(body)}
		v.Container, v.Codec = sniff(body)
		c.voices[digest(r.Header.Get("X-JustBloom-Message"))] = v
		w.WriteHeader(http.StatusOK)
		return
	}
	var d struct {
		Type       string           `json:"type"`
		State      string           `json:"state"`
		Historical bool             `json:"historical"`
		Items      []normalize.Item `json:"items"`
		MessageID  string           `json:"messageId"`
		MessageIDs []string         `json:"messageIds"`
		PeerID     string           `json:"peerId"`
		Body       string           `json:"body"`
		PendingID  string           `json:"pendingId"`
		FinalID    string           `json:"finalId"`
		Challenges int              `json:"challenges"`
		Intake     *struct {
			SetAside int  `json:"setAside"`
			Waiting  int  `json:"waiting"`
			Lost     int  `json:"lost"`
			Full     bool `json:"full"`
			Dropped  *int `json:"requestsDropped"`
		} `json:"intake"`
		Import *struct {
			Done  int `json:"chatsDone"`
			Total int `json:"chatsTotal"`
		} `json:"import"`
	}
	if sub != "" || json.Unmarshal(body, &d) != nil {
		w.Header().Set("X-JustBloom-Delivery", "invalid_delivery")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch d.Type {
	case "messages":
		for _, it := range d.Items {
			c.item(it, d.Historical)
		}
	case "heartbeat":
		c.beats++
		c.beatAt = time.Now()
		c.n.Challenges += d.Challenges
		if d.Intake != nil {
			c.intake.SetAside, c.intake.Waiting = d.Intake.SetAside, d.Intake.Waiting
			c.intake.MostAside = max(c.intake.MostAside, d.Intake.SetAside)
			c.intake.MostWaiting = max(c.intake.MostWaiting, d.Intake.Waiting)
			c.intake.Lost += d.Intake.Lost
			c.full = c.full || d.Intake.Full
			if d.Intake.Dropped != nil {
				c.n.RequestsDropped += *d.Intake.Dropped
			}
		}
	case "edited":
		c.person(d.PeerID, time.Now())
		for _, m := range c.marks {
			if m.id == digest(d.MessageID) {
				m.editedTo = c.code(d.Body)
			}
		}
	case "deleted":
		c.person(d.PeerID, time.Now())
		for _, id := range d.MessageIDs {
			c.gone[digest(id)] = true
		}
	case "sent":
		c.finals[digest(d.PendingID)] = digest(messageID(d.FinalID))
	case "state":
		if d.State == "signed_out" || d.State == "check_needed" || d.State == "blocked" {
			c.stopped = d.State
		}
		if d.Import != nil {
			c.n.ChatsRead, c.n.Chats = d.Import.Done, d.Import.Total
			c.n.Pages++
		}
	}
	w.WriteHeader(http.StatusOK)
}

// person notes when anything of somebody came first. What was sent before this run does not count.
func (c *crm) person(id string, sent time.Time) {
	if d := digest(id); c.people[d].IsZero() && !sent.Before(c.from.Add(-slack)) {
		c.people[d] = time.Now()
	}
}

// expect asks for a test text: only what is sent after this is taken for it.
func (c *crm) expect(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked[n] = time.Now()
}

// wantContent asks for a voice message or a photo: only what is sent after this is taken for it.
func (c *crm) wantContent() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.content = time.Now()
	c.in, c.out = Voice{}, Voice{}
}

// bind makes a person one of those under test.
func (c *crm) bind(peer string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bound[peer] = true
}

func (c *crm) item(it normalize.Item, historical bool) {
	c.itemAt = time.Now()
	id := digest(it.RemoteID)
	plain := plainID(messageID(it.RemoteID))
	sent := time.UnixMilli(it.SentAt)
	c.person(it.PeerID, sent)
	n := c.code(it.Body)
	if at := c.asked[n]; n > 0 && (n < restartBase || n > stretchBase) && !at.IsZero() && !sent.Before(at.Add(-slack)) {
		if m := c.marks[n]; m != nil {
			m.times, m.live = m.times+1, m.live || !historical
		} else {
			c.marks[n] = &mark{times: 1, history: historical, live: !historical, sentAt: it.SentAt, expiresAt: it.ExpiresAt, plain: plain, out: it.Direction == "outbound", peerID: it.PeerID, id: digest(messageID(it.RemoteID)), at: time.Now()}
		}
	}
	if n >= restartBase && n <= stretchBase && it.Direction == "inbound" && c.bound[it.PeerID] && !sent.Before(c.from.Add(-slack)) {
		c.number(n, it.SentAt, plain, historical)
	}
	if c.seen[id] {
		if historical {
			c.n.HistoryRepeats++
		} else {
			c.n.Duplicates++
		}
		return
	}
	c.seen[id] = true
	unreadable := it.Kind == normalize.KindUnsupported && it.Body == normalize.LineUnreadable
	voice, uploaded := c.voices[id]
	delete(c.voices, id)
	if historical {
		c.n.HistoryItems++
		if unreadable {
			c.n.HistoryBad++
		}
		if uploaded {
			c.audio++
		}
		if c.oldest == 0 || it.SentAt < c.oldest {
			c.oldest = it.SentAt
		}
		return
	}
	c.n.LiveItems++
	if unreadable {
		c.n.Undecryptable++
	}
	asked := c.bound[it.PeerID] && !c.content.IsZero() && !sent.Before(c.content.Add(-slack))
	if strings.HasPrefix(it.Body, "[View-once ") && it.Direction == "inbound" && asked {
		c.once++
		if it.Voice != nil || uploaded {
			c.n.ViewOnceSaved++
		}
	}
	if uploaded && it.Direction == "inbound" && asked {
		c.in = voice
	} else if uploaded && asked {
		c.out = voice
	}
}

// number notes one message sent during the restarts: from 1001 in encrypted chats, from 2001 in others.
func (c *crm) number(n int, sentAt int64, plain, historical bool) {
	kind := n/restartBase - 1
	if kind > 1 || n%restartBase == 0 || (kind == 1) != plain {
		c.odd++
		c.elsewhere[n] = true
		return
	}
	if old := c.numbers[kind][n%restartBase]; old != nil {
		old.times++
		return
	}
	c.numbers[kind][n%restartBase] = &numbered{1, historical, sentAt, time.Now()}
}

// since says whether a number of a kind of chat came after a moment, and was sent after an earlier one: a late arrival
// of what was sent in another window is nothing that was on the way in this one.
func (c *crm) since(kind int, sent, came time.Time) bool {
	for _, x := range c.numbers[kind] {
		if x.at.After(came) && time.UnixMilli(x.sentAt).After(sent) {
			return true
		}
	}
	return false
}

// between counts the numbers of a kind of chat that were sent in a stretch, by Facebook's time.
func (c *crm) between(kind int, from, to time.Time) (n int) {
	for _, x := range c.numbers[kind] {
		if at := time.UnixMilli(x.sentAt); at.After(from) && at.Before(to) {
			n++
		}
	}
	return
}

// highest is the highest number of a kind of chat that came: the owner sent at least that many.
func (c *crm) highest(kind int) (n int) {
	for i := range c.numbers[kind] {
		if !c.slips[kind][i] {
			n = max(n, i)
		}
	}
	return
}

// gaps are the numbers 1 to last that did not come, in order.
func (c *crm) gaps(kind, last int) (out []int) {
	for n := 1; n <= last; n++ {
		if c.numbers[kind][n] == nil {
			out = append(out, n)
		}
	}
	return
}

// arrived counts the numbers 1 to last that came, in one kind of chat.
func (c *crm) arrived(kind, last int) (got, asHistory, twice int) {
	for n, x := range c.numbers[kind] {
		if n > last {
			continue
		}
		got++
		if x.history {
			asHistory++
		}
		if x.times > 1 {
			twice++
		}
	}
	return
}

func (c *crm) get(f func(c *crm)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

// mark is a copy of what is known of a test text, or nil.
func (c *crm) mark(n int) (out *mark) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m := c.marks[n]; m != nil {
		v := *m
		out = &v
	}
	return
}

// unsent says whether a test text was reported as unsent for everyone.
func (c *crm) unsent(n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.marks[n]
	return m != nil && c.gone[m.id]
}

func (c *crm) days(now time.Time) int {
	if c.oldest == 0 {
		return 0
	}
	return int(now.Sub(time.UnixMilli(c.oldest)).Hours() / 24)
}
