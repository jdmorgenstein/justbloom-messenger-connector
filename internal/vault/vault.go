// Package vault is the connector's client for its session's vault Durable
// Object, reached at http://state.internal through the hosting Worker (T120
// edge cases 6.1 and 7). Rows are AES-256-GCM with the session key and the
// row's key as additional data; the key is the row's prefix and the HMAC of
// its logical name, so the vault never sees a name. Commits are
// compare-and-swap on the vault's revision: a commit either lands whole or
// not at all, and a lost answer is recovered by sending the same batch again.
package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"
)

// Prefixes a row name may start with (edge cases 6.1).
var Prefixes = map[byte]bool{'l': true, 'd': true, 'c': true, 'q': true, 's': true}

// Context is what the hosting Worker hands the connector for one session.
type Context struct {
	Session       string `json:"session"`
	EncryptionKey string `json:"encryptionKey"`
	Lease         string `json:"lease"`
}

// Client is one session's vault.
type Client struct {
	origin  string
	http    *http.Client
	session string
	lease   string
	aead    cipher.AEAD
	mac     []byte

	mu       sync.Mutex
	revision int64
	unsure   bool // the last commit's answer never came: it may have been applied
	unopened []string
}

// Unopened is the keys of the rows the last Load could not open. They stay in the vault and are
// counted (T120.md, "A row that cannot be opened"); their names cannot be read.
func (c *Client) Unopened() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.unopened)
}

// ErrConflict means the vault moved on (another generation, or a revoke): the session must stop.
var ErrConflict = errors.New("vault: scope or revision changed")

// Open reads the session's context with the admin token and returns its client.
func Open(ctx context.Context, h *http.Client, origin, adminToken, session string) (*Client, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/sessions/"+url.PathEscape(session)+"/context", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault: context answered %d", resp.StatusCode)
	}
	var c Context
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&c); err != nil {
		return nil, err
	}
	if c.Session != session {
		return nil, errors.New("vault: context for another session")
	}
	return New(h, origin, c)
}

// New makes a client from a context.
func New(h *http.Client, origin string, c Context) (*Client, error) {
	key, err := base64.StdEncoding.DecodeString(c.EncryptionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("vault: bad session key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("messenger-vault-names-v1"))
	return &Client{origin: origin, http: h, session: c.Session, lease: c.Lease, aead: aead, mac: m.Sum(nil)}, nil
}

// Key is a logical name's vault key: its prefix and the HMAC of the name.
func (c *Client) Key(name string) (string, error) {
	if len(name) < 3 || name[1] != ':' || !Prefixes[name[0]] {
		return "", fmt.Errorf("vault: bad row name prefix")
	}
	m := hmac.New(sha256.New, c.mac)
	m.Write([]byte(name))
	return string(name[0]) + ":" + hex.EncodeToString(m.Sum(nil)), nil
}

type sealed struct {
	Name  string `json:"n"`
	Value []byte `json:"v"`
}

type row struct {
	Session string `json:"session"`
	Opaque  string `json:"opaque"`
}

type wireRow struct {
	Key string `json:"key"`
	Row *row   `json:"row"`
}

func (c *Client) seal(key, name string, value []byte) (*row, error) {
	plain, err := json.Marshal(sealed{name, value})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := c.aead.Seal(nonce, nonce, plain, []byte(c.session+":"+key))
	return &row{Session: c.session, Opaque: base64.StdEncoding.EncodeToString(out)}, nil
}

func (c *Client) open(key string, r row) (sealed, error) {
	var s sealed
	data, err := base64.StdEncoding.DecodeString(r.Opaque)
	if err != nil || len(data) < c.aead.NonceSize() || r.Session != c.session {
		return s, errors.New("vault: malformed row")
	}
	plain, err := c.aead.Open(nil, data[:c.aead.NonceSize()], data[c.aead.NonceSize():], []byte(c.session+":"+key))
	if err != nil {
		return s, errors.New("vault: row does not open")
	}
	err = json.Unmarshal(plain, &s)
	return s, err
}

func (c *Client) do(ctx context.Context, method, query string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+"/sessions/"+url.PathEscape(c.session)+"/state"+query, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.lease)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusConflict {
		return nil, ErrConflict
	} else if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault: state answered %d", resp.StatusCode)
	}
	return data, nil
}

// Load reads every row (paged) and remembers the revision it read at.
func (c *Client) Load(ctx context.Context) (map[string][]byte, error) {
	c.mu.Lock() // not between a commit and its revision
	defer c.mu.Unlock()
	out := map[string][]byte{}
	c.unopened = nil
	after := ""
	for {
		data, err := c.do(ctx, http.MethodGet, "?after="+url.QueryEscape(after), nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Revision int64     `json:"revision"`
			Rows     []wireRow `json:"rows"`
			After    string    `json:"after"`
		}
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Rows {
			if r.Row == nil {
				continue
			}
			s, err := c.open(r.Key, *r.Row)
			if want, _ := c.Key(s.Name); err != nil || want != r.Key {
				// One row that cannot be opened stops nothing else: it stays, and is told.
				c.unopened = append(c.unopened, r.Key)
				continue
			}
			out[s.Name] = s.Value
		}
		c.revision = page.Revision
		if page.After == "" {
			return out, nil
		}
		after = page.After
	}
}

// Commit writes puts and deletes as one compare-and-swap batch at the
// current revision. A transport failure is retried with the same encrypted
// batch, which the vault acknowledges once if it had already applied it.
func (c *Client) Commit(ctx context.Context, puts map[string][]byte, dels []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := make([]string, 0, len(puts))
	for n := range puts {
		names = append(names, n)
	}
	sort.Strings(names)
	rows := make([]wireRow, 0, len(puts)+len(dels))
	for _, n := range names {
		key, err := c.Key(n)
		if err != nil {
			return err
		}
		r, err := c.seal(key, n, puts[n])
		if err != nil {
			return err
		}
		rows = append(rows, wireRow{Key: key, Row: r})
	}
	for _, n := range dels {
		key, err := c.Key(n)
		if err != nil {
			return err
		}
		rows = append(rows, wireRow{Key: key})
	}
	if c.unsure {
		// Only this process writes at this lease, so one revision on is the commit whose answer was lost.
		now, err := c.current(ctx)
		if err != nil {
			return err
		}
		if now != c.revision && now != c.revision+1 {
			return ErrConflict
		}
		c.revision, c.unsure = now, false
	}
	batch := map[string]any{"revision": c.revision, "rows": rows}
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		data, err := c.do(ctx, http.MethodPost, "", batch)
		if errors.Is(err, ErrConflict) {
			return err
		} else if err != nil {
			last = err
			select {
			case <-ctx.Done():
				c.unsure = true
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 200 * time.Millisecond):
			}
			continue
		}
		var answer struct {
			Revision int64 `json:"revision"`
		}
		if err := json.Unmarshal(data, &answer); err != nil {
			c.unsure = true
			return err
		}
		c.revision = answer.Revision
		return nil
	}
	c.unsure = true
	return last
}

// current asks for the vault's revision with no rows: every key sorts before "~".
func (c *Client) current(ctx context.Context) (int64, error) {
	data, err := c.do(ctx, http.MethodGet, "?after=~", nil)
	if err != nil {
		return 0, err
	}
	var page struct {
		Revision int64 `json:"revision"`
	}
	err = json.Unmarshal(data, &page)
	return page.Revision, err
}
