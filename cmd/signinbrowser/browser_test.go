package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPickCookiesKeepsOnlyAllowedOnTheDomain(t *testing.T) {
	got := pickCookies([]cookie{
		{Name: "c_user", Value: "1", Domain: ".facebook.com"},
		{Name: "xs", Value: "2", Domain: "facebook.com"},
		{Name: "datr", Value: "3", Domain: "www.facebook.com"},
		{Name: "presence", Value: "x", Domain: ".facebook.com"}, // not allow-listed
		{Name: "c_user", Value: "evil", Domain: ".notfacebook.com"},
		{Name: "fr", Value: "", Domain: ".facebook.com"}, // empty
		{Name: "SID", Value: "g", Domain: ".google.com"},
	}, "facebook.com")
	want := map[string]string{"c_user": "1", "xs": "2", "datr": "3"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

func TestSignedInNeedsCookiesAndAFacebookPageThatIsNotACheck(t *testing.T) {
	ok := map[string]string{"c_user": "1", "xs": "2", "datr": "3"}
	cases := []struct {
		urls []string
		c    map[string]string
		want bool
	}{
		{[]string{"https://www.facebook.com/"}, ok, true},
		{[]string{"https://www.facebook.com/?sk=h_chr"}, ok, true},
		{[]string{"https://www.facebook.com/checkpoint/1501092823525282/"}, ok, false},
		{[]string{"https://www.facebook.com/two_step_verification/authentication/"}, ok, false},
		{[]string{"https://www.facebook.com/auth_platform/afad/"}, ok, false},
		{[]string{"https://www.facebook.com/login/"}, ok, false},
		{[]string{"https://accounts.google.com/x", "https://www.facebook.com/checkpoint/"}, ok, false},
		{[]string{"https://accounts.google.com/x", "https://www.facebook.com/"}, ok, true},
		{[]string{"https://web.facebook.com/"}, ok, true},
		{[]string{"https://www.facebook.com/", "https://www.facebook.com/checkpoint/"}, ok, false}, // a check open in another tab
		{[]string{"https://www.facebook.com/", "https://m.facebook.com/two_step_verification/x"}, ok, false},
		{[]string{"https://m.facebook.com/"}, ok, false},
		{[]string{"https://www.facebook.com/"}, map[string]string{"c_user": "1", "xs": "2"}, false},
		{nil, ok, false},
	}
	for i, c := range cases {
		if got := signedIn(c.urls, c.c); got != c.want {
			t.Errorf("case %d %v: got %v", i, c.urls, got)
		}
	}
}

// fakeChrome answers CDP calls on a pipe pair the way Chrome frames them (NUL-separated JSON).
func fakeChrome(t *testing.T, answer func(m cdpMsg) (json.RawMessage, []cdpMsg)) *cdp {
	t.Helper()
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	go func() {
		buf := make([]byte, 0, 4096)
		one := make([]byte, 1)
		for {
			if _, err := toR.Read(one); err != nil {
				fromW.Close()
				return
			}
			if one[0] != 0 {
				buf = append(buf, one[0])
				continue
			}
			var m cdpMsg
			json.Unmarshal(buf, &m)
			buf = buf[:0]
			res, evs := answer(m)
			for _, e := range evs {
				b, _ := json.Marshal(e)
				fromW.Write(append(b, 0))
			}
			b, _ := json.Marshal(cdpMsg{ID: m.ID, Result: res, SessionID: m.SessionID})
			fromW.Write(append(b, 0))
		}
	}()
	t.Cleanup(func() { toW.Close() })
	return newCDP(fromR, toW)
}

func TestCDPMatchesAnswersAndPassesEvents(t *testing.T) {
	c := fakeChrome(t, func(m cdpMsg) (json.RawMessage, []cdpMsg) {
		if m.Method == "Target.getTargets" {
			return json.RawMessage(`{"targetInfos":[]}`), []cdpMsg{{Method: "Target.targetCreated", Params: json.RawMessage(`{"targetInfo":{"targetId":"T1","type":"page","url":"about:blank"}}`)}}
		}
		return json.RawMessage(`{"echo":"` + m.Method + `","session":"` + m.SessionID + `"}`), nil
	})
	ctx := context.Background()
	r, err := c.call(ctx, "S1", "Page.enable", nil)
	if err != nil || !strings.Contains(string(r), `"echo":"Page.enable"`) || !strings.Contains(string(r), `"session":"S1"`) {
		t.Fatalf("got %s %v", r, err)
	}
	if _, err := c.call(ctx, "", "Target.getTargets", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-c.events:
		if ev.Method != "Target.targetCreated" {
			t.Fatalf("event %v", ev.Method)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event")
	}
}

func TestCDPCallFailsWhenTheBrowserIsGone(t *testing.T) {
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	c := newCDP(fromR, toW)
	go io.Copy(io.Discard, toR)
	fromW.Close() // Chrome exited
	<-c.done
	if _, err := c.call(context.Background(), "", "Browser.getVersion", nil); err == nil {
		t.Fatal("want an error")
	}
}

func TestInputRefusedWhenNoWindowIsOpen(t *testing.T) {
	b := &browser{newFrame: make(chan struct{})}
	if err := b.do(context.Background(), input{T: "tap", X: .5, Y: .5}); err == nil {
		t.Fatal("want refusal")
	}
}

func TestInputPassesTheTapAndLimitsText(t *testing.T) {
	var calls []string
	c := fakeChrome(t, func(m cdpMsg) (json.RawMessage, []cdpMsg) {
		calls = append(calls, m.Method+" "+string(m.Params))
		return json.RawMessage(`{}`), nil
	})
	b := &browser{newFrame: make(chan struct{}), state: bOpen, c: c, active: "S1", fw: 400, fh: 800}
	ctx := context.Background()
	if err := b.do(ctx, input{T: "tap", X: .5, Y: .25}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, `"type":"mousePressed"`) || !strings.Contains(joined, `"x":200`) || !strings.Contains(joined, `"y":200`) {
		t.Fatalf("tap calls: %s", joined)
	}
	if err := b.do(ctx, input{T: "tap", X: 7, Y: -3}); err != nil { // clamped onto the page
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), `"x":400,"y":0`) {
		t.Fatalf("not clamped: %s", strings.Join(calls, "\n"))
	}
	if err := b.do(ctx, input{T: "text", S: strings.Repeat("a", 501)}); err == nil {
		t.Fatal("501 characters accepted")
	}
	if err := b.do(ctx, input{T: "key", K: "F12"}); err == nil {
		t.Fatal("unknown key accepted")
	}
	if err := b.do(ctx, input{T: "navigate", S: "https://example.com"}); err == nil {
		t.Fatal("navigation accepted")
	}
	calls = nil
	if err := b.do(ctx, input{T: "key", K: "Enter"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), `"text":"\r"`) {
		t.Fatalf("Enter without text: %v", calls)
	}
}

func TestBrowserRoutesNeedTheKey(t *testing.T) {
	srv := httptest.NewServer(mux(testKey))
	defer srv.Close()
	for _, p := range []string{"/browser/start", "/browser/frame", "/browser/input", "/browser/close", "/browser/state", "/cookies", "/health"} {
		for _, method := range []string{"GET", "POST"} {
			req, _ := http.NewRequest(method, srv.URL+p, strings.NewReader(`{}`))
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusNotFound {
				t.Fatalf("%s %s without key: %d", method, p, res.StatusCode)
			}
		}
	}
}

func TestFrameAnswersNoContentWhenClosed(t *testing.T) {
	srv := httptest.NewServer(mux(testKey))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/browser/frame?after=0", nil)
	req.Header.Set("Authorization", "Bearer "+testKey)
	start := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent || time.Since(start) > 2*time.Second {
		t.Fatalf("status %d after %v", res.StatusCode, time.Since(start))
	}
}

const testKey = "test-admin-token-0123456789abcdef0123456789abcdef"

func get(t *testing.T, srv *httptest.Server, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+testKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// T368: one sign-in per container: no new window after a sign-in.
func TestStartRefusedAfterASignIn(t *testing.T) {
	for _, state := range []string{bSignedIn, bHanded} {
		b := &browser{newFrame: make(chan struct{}), state: state}
		if code, _ := b.start(); code != http.StatusConflict || b.gen != 0 {
			t.Fatalf("%s: code %d gen %d", state, code, b.gen)
		}
	}
}

// T368: the cookies are answered once, to the key only, and nothing holds them after.
func TestCookiesAreAnsweredOnceThenGone(t *testing.T) {
	srv := httptest.NewServer(mux(testKey))
	defer srv.Close()
	if code, _ := get(t, srv, "/cookies"); code != http.StatusNotFound {
		t.Fatalf("before a sign-in: %d", code)
	}
	br.mu.Lock()
	br.state, br.signed = bSignedIn, map[string]string{"c_user": "1", "xs": "x", "datr": "d"}
	br.mu.Unlock()
	defer func() { br.mu.Lock(); br.state, br.note, br.signed = bIdle, "", nil; br.mu.Unlock() }()
	req, _ := http.NewRequest("GET", srv.URL+"/cookies", nil)
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != http.StatusNotFound {
		t.Fatalf("without the key: %d", res.StatusCode)
	}
	code, body := get(t, srv, "/cookies")
	var got struct{ Cookies map[string]string }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil || got.Cookies["xs"] != "x" || len(got.Cookies) != 3 {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := get(t, srv, "/cookies"); code != http.StatusNotFound {
		t.Fatalf("a second fetch: %d", code)
	}
	br.mu.Lock()
	defer br.mu.Unlock()
	if br.signed != nil || br.state != bHanded {
		t.Fatalf("after the fetch: %v %q", br.signed, br.state)
	}
}

// T368: the state route says the state and a code, never a page or cookie.
func TestStateCarriesCodesOnly(t *testing.T) {
	srv := httptest.NewServer(mux(testKey))
	defer srv.Close()
	br.mu.Lock()
	br.state, br.note, br.frame = bClosed, nIdle, []byte("JPEGDATA")
	br.mu.Unlock()
	defer func() { br.mu.Lock(); br.state, br.note, br.frame = bIdle, "", nil; br.mu.Unlock() }()
	code, body := get(t, srv, "/browser/state")
	if code != http.StatusOK || body != `{"note":"idle","state":"closed"}`+"\n" {
		t.Fatalf("%d %q", code, body)
	}
}

// T368: a short key refuses everything.
func TestAShortKeyRefusesEverything(t *testing.T) {
	srv := httptest.NewServer(mux("short"))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/browser/state", nil)
	req.Header.Set("Authorization", "Bearer short")
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != http.StatusNotFound {
		t.Fatalf("%d", res.StatusCode)
	}
}

func TestStartRefusedWhileTheLastWindowIsStillClosing(t *testing.T) {
	b := &browser{newFrame: make(chan struct{}), state: bClosed, alive: true}
	if code, msg := b.start(); code != http.StatusConflict || !strings.Contains(msg, "still closing") {
		t.Fatalf("code %d %q", code, msg)
	}
	if b.gen != 0 {
		t.Fatal("a refused start changed gen")
	}
}
