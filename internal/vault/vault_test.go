package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// hostVault answers like messenger-hosting/vault.ts: opaque rows by key, compare-and-swap on the revision.
type hostVault struct {
	mu       sync.Mutex
	rows     map[string]row
	revision int64
	lease    string
}

var keyPattern = regexp.MustCompile(`^[ldcqs]:[a-f0-9]{64}$`)

func (h *hostVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+h.lease {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet {
		var out []wireRow
		for k, v := range h.rows {
			v := v
			out = append(out, wireRow{Key: k, Row: &v})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": h.revision, "rows": out, "after": ""})
		return
	}
	body, _ := io.ReadAll(r.Body)
	var batch struct {
		Revision int64     `json:"revision"`
		Rows     []wireRow `json:"rows"`
	}
	_ = json.Unmarshal(body, &batch)
	if batch.Revision != h.revision {
		w.WriteHeader(http.StatusConflict)
		return
	}
	for _, rw := range batch.Rows {
		if !keyPattern.MatchString(rw.Key) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if rw.Row == nil {
			delete(h.rows, rw.Key)
		} else {
			h.rows[rw.Key] = *rw.Row
		}
	}
	h.revision++
	_ = json.NewEncoder(w).Encode(map[string]int64{"revision": h.revision})
}

func TestRowsAreSealedUnderHashedKeysAndRestore(t *testing.T) {
	host := &hostVault{rows: map[string]row{}, lease: "lease"}
	srv := httptest.NewServer(host)
	defer srv.Close()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	c, err := New(srv.Client(), srv.URL, Context{Session: "aaaaaaaa-aaaa-4aaa-8aaa-000000000001", EncryptionKey: key, Lease: "lease"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Commit(ctx, map[string][]byte{"l:login": []byte("cookie-canary"), "d:sess:1": []byte("signal")}, nil); err != nil {
		t.Fatal(err)
	}
	for k, r := range host.rows {
		if strings.Contains(k, "login") || strings.Contains(r.Opaque, "cookie-canary") {
			t.Fatal("a name or a value reached the vault in clear")
		}
	}
	if err := c.Commit(ctx, nil, []string{"d:sess:1"}); err != nil {
		t.Fatal(err)
	}
	again, _ := New(srv.Client(), srv.URL, Context{Session: "aaaaaaaa-aaaa-4aaa-8aaa-000000000001", EncryptionKey: key, Lease: "lease"})
	rows, err := again.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(rows["l:login"]) != "cookie-canary" || len(rows) != 1 {
		t.Fatalf("restored %v", rows)
	}
	// A row that cannot be opened stops nothing else (T120.md, "A row that cannot be opened"): the rest
	// loads, and its key is told, so the session counts it. It stays in the vault.
	if err := c.Commit(ctx, map[string][]byte{"q:000001": []byte("queued")}, nil); err != nil {
		t.Fatal(err)
	}
	damaged, _ := c.Key("q:000001")
	r := host.rows[damaged]
	r.Opaque = base64.StdEncoding.EncodeToString([]byte("not sealed by this key at all, long enough"))
	host.rows[damaged] = r
	other, _ := c.Key("l:login")
	moved := host.rows[other]
	host.rows["swapped"] = moved // a sealed row under another row's key does not open either
	rows, err = again.Load(ctx)
	if err != nil || string(rows["l:login"]) != "cookie-canary" || len(rows) != 1 {
		t.Fatalf("one damaged row stopped the load: %v %v", rows, err)
	}
	if got := again.Unopened(); len(got) != 2 || !slices.Contains(got, damaged) || !slices.Contains(got, "swapped") {
		t.Fatalf("unopened %v", got)
	}
	if _, ok := host.rows[damaged]; !ok {
		t.Fatal("the row that did not open was deleted")
	}
	delete(host.rows, "swapped")
	if _, err := again.Load(ctx); err != nil || len(again.Unopened()) != 1 {
		t.Fatalf("a second load still tells the first one's rows: %v", again.Unopened())
	}
	// A stale revision (another container) is a conflict, never applied.
	host.revision = 99
	if err := c.Commit(ctx, map[string][]byte{"q:1": []byte("x")}, nil); err != ErrConflict {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	if _, err := c.Key("x:bad"); err == nil {
		t.Fatal("an unknown prefix was accepted")
	}
}
