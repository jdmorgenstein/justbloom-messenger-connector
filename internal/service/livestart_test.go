package service

import (
	"strings"
	"testing"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
)

// T120 step 5: the live start comes in Just Bloom's answer to "ready", is kept in the vault (s:live) and told to
// the provider at once and, after a restart, before it connects.
func TestTheLiveStartIsKeptAndTold(t *testing.T) {
	rows := signedInRows()
	delete(rows, "s:accepted")
	rows["q:000000000000000000001-000001"] = []byte(`{"body":{"type":"state","state":"ready","account":{"id":"100000000000001","name":"Ana"}}}`)
	be := &backend{reply: `{"ok":true,"liveStart":1765400000000}`}
	c := c2World(t, rows, be)
	for i := 0; i < 400 && c.vault.live() != "1765400000000"; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if got := c.vault.live(); got != "1765400000000" {
		t.Fatalf("s:live = %q", got)
	}
	if !told(c, "1765400000000") {
		t.Fatal("the provider was not told the live start")
	}
	// After a restart: told before Connect.
	again := c2WorldOver(t, c.vault, &backend{})
	calls := again.fake.Calls()
	for i := 0; i < 400 && !hasCall(calls, "Connect"); i++ {
		time.Sleep(5 * time.Millisecond)
		calls = again.fake.Calls()
	}
	order := []string{}
	for _, call := range calls {
		if call.Method == "LiveStart" || call.Method == "Connect" {
			order = append(order, call.Method+":"+call.Detail)
		}
	}
	if len(order) < 2 || order[0] != "LiveStart:1765400000000" || !strings.HasPrefix(order[1], "Connect") {
		t.Fatalf("%v", order)
	}
}

func told(c *c2, ms string) bool {
	for i := 0; i < 400; i++ {
		for _, call := range c.fake.Calls() {
			if call.Method == "LiveStart" && call.Detail == ms {
				return true
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func hasCall(calls []fake.Call, method string) bool {
	for _, c := range calls {
		if c.Method == method {
			return true
		}
	}
	return false
}

func (v *memVault) live() string {
	s, _ := v.row("s:live")
	return s
}

// T120 step 5: the answer to "ready" also carries the history start; it is kept as s:hist in the same commit and
// told to the provider, after a restart too, before Connect.
func TestTheHistoryStartIsKeptAndTold(t *testing.T) {
	rows := signedInRows()
	delete(rows, "s:accepted")
	rows["q:000000000000000000001-000001"] = []byte(`{"body":{"type":"state","state":"ready","account":{"id":"100000000000001","name":"Ana"}}}`)
	be := &backend{reply: `{"ok":true,"liveStart":1765400000000,"historyStart":1733864000000}`}
	c := c2World(t, rows, be)
	for i := 0; i < 400 && c.vault.live() != "1765400000000"; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if got, _ := c.vault.row("s:hist"); got != "1733864000000" {
		t.Fatalf("s:hist = %q", got)
	}
	if !toldHistory(c.fake.Calls, "1733864000000") {
		t.Fatal("the provider was not told the history start")
	}
	again := c2WorldOver(t, c.vault, &backend{})
	calls := again.fake.Calls()
	for i := 0; i < 400 && !hasCall(calls, "Connect"); i++ {
		time.Sleep(5 * time.Millisecond)
		calls = again.fake.Calls()
	}
	order := []string{}
	for _, call := range calls {
		if call.Method == "HistoryStart" || call.Method == "Connect" {
			order = append(order, call.Method+":"+call.Detail)
		}
	}
	if len(order) < 2 || order[0] != "HistoryStart:1733864000000" || !strings.HasPrefix(order[1], "Connect") {
		t.Fatalf("%v", order)
	}
}

func toldHistory(calls func() []fake.Call, ms string) bool {
	for i := 0; i < 400; i++ {
		for _, call := range calls() {
			if call.Method == "HistoryStart" && call.Detail == ms {
				return true
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}
