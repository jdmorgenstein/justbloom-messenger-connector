package main

// T368 (ported from the T218 remote-browser test): one real Chromium runs in
// this container, on a virtual display (Xvfb), for one person's sign-in. The
// person sees its page live in Just Bloom and taps and types into it: they sign
// in on Facebook's own page and complete any check Facebook asks for
// themselves. When the page shows they are signed in, the browser closes, its
// profile is deleted, and the five facebook.com cookies wait in memory for the
// hosting Worker's one GET /cookies, which moves them to the person's
// Messenger session. Nothing else ever sees them.
//
// What this does NOT do (T120 owner decision, T216/T218/T368 brief): no user-agent
// or device override, no automation flags (--enable-automation, headless), no
// script injected into any page, no navigation the person did not make. The
// browser is driven over --remote-debugging-pipe only to show its picture and
// pass on the person's own taps and keys. There is no address bar: the person
// can only go where Facebook's pages take them.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------- settings

// Overridable by environment for the local test against fake pages.
var (
	browserBin   = envOr("BROWSER_BIN", "/usr/bin/chromium")
	startURL     = envOr("BROWSER_START_URL", "https://www.facebook.com/")
	signinHosts  = strings.Split(envOr("BROWSER_SIGNIN_HOSTS", "www.facebook.com,web.facebook.com"), ",") // a signed-in page is on one of these
	cookieDomain = envOr("BROWSER_COOKIE_DOMAIN", "facebook.com")                                         // the session cookies' domain
	useXvfb      = os.Getenv("BROWSER_NO_XVFB") == ""
	noSandbox    = os.Getenv("BROWSER_NO_SANDBOX") == "1" // set in the image: the container has no user namespaces
	headlessTest = os.Getenv("BROWSER_HEADLESS_FOR_LOCAL_TEST") == "1"
	watchEvery   = envDuration("BROWSER_WATCH_EVERY", 2*time.Second) // how often the sign-in watch looks at the page and cookies
)

func envDuration(k string, d time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return d
}

const (
	winW, winH   = 480, 860         // the browser window, CSS px; the page shows it scaled to fit
	idleClose    = 15 * time.Minute // no taps, keys or frame requests for this long: close
	maxOpen      = 40 * time.Minute // a sign-in window never stays open longer
	frameWait    = 8 * time.Second  // long-poll for a new picture
	maxTextInput = 500              // characters per typed chunk
	cookiesKept  = 2 * time.Minute  // signed-in cookies wait this long for the hosting Worker, then are dropped
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// The same rules as the window test's launcher (launcher.mjs): only these five
// cookies leave the browser, the first three are required, and the page must
// not be a sign-in or check page.
var allowedCookies = []string{"c_user", "xs", "datr", "sb", "fr"}
var requiredCookies = []string{"c_user", "xs", "datr"}
var blockedPaths = []string{"/login", "/checkpoint", "/two_step_verification", "/two_factor", "/recover", "/confirmemail", "/auth_platform"}

type cookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

// pickCookies keeps only the allow-listed names on the session's domain.
func pickCookies(list []cookie, domain string) map[string]string {
	out := map[string]string{}
	for _, c := range list {
		d := strings.TrimPrefix(c.Domain, ".")
		if d != domain && !strings.HasSuffix(d, "."+domain) {
			continue
		}
		for _, n := range allowedCookies {
			if c.Name == n && c.Value != "" {
				out[n] = c.Value
			}
		}
	}
	return out
}

func hasRequired(c map[string]string) bool {
	for _, n := range requiredCookies {
		if c[n] == "" {
			return false
		}
	}
	return true
}

// signedIn: the required cookies are there, some open page is on a sign-in
// host and not on a login or check path, and NO open page on the session's
// domain is on a login or check path (a check still in progress in any tab
// means not signed in yet). checkSignedIn also needs two looks in a row.
func signedIn(pageURLs []string, c map[string]string) bool {
	if !hasRequired(c) {
		return false
	}
	home := false
	for _, raw := range pageURLs {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := u.Host
		onDomain := h == cookieDomain || strings.HasSuffix(u.Hostname(), "."+cookieDomain) || u.Hostname() == cookieDomain
		blocked := false
		for _, p := range blockedPaths {
			if strings.HasPrefix(u.Path, p) {
				blocked = true
				break
			}
		}
		if onDomain && blocked {
			return false
		}
		for _, sh := range signinHosts {
			if h == strings.TrimSpace(sh) && !blocked {
				home = true
			}
		}
	}
	return home
}

// ---------------------------------------------------------------- DevTools pipe

type cdpMsg struct {
	ID        int64                     `json:"id,omitempty"`
	Method    string                    `json:"method,omitempty"`
	Params    json.RawMessage           `json:"params,omitempty"`
	Result    json.RawMessage           `json:"result,omitempty"`
	Error     *struct{ Message string } `json:"error,omitempty"`
	SessionID string                    `json:"sessionId,omitempty"`
}

type cdp struct {
	w       io.Writer
	wmu     sync.Mutex
	mu      sync.Mutex
	next    int64
	pending map[int64]chan cdpMsg
	events  chan cdpMsg
	done    chan struct{}
}

func newCDP(r io.Reader, w io.Writer) *cdp {
	c := &cdp{w: w, pending: map[int64]chan cdpMsg{}, events: make(chan cdpMsg, 256), done: make(chan struct{})}
	go c.read(r)
	return c
}

// read splits the pipe on NUL bytes, as Chrome's --remote-debugging-pipe frames it.
func (c *cdp) read(r io.Reader) {
	defer close(c.done)
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		b, err := br.ReadBytes(0)
		if err != nil {
			c.mu.Lock()
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.mu.Unlock()
			return
		}
		var m cdpMsg
		if json.Unmarshal(b[:len(b)-1], &m) != nil {
			continue
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		select {
		case c.events <- m:
		default: // a slow reader drops events; a later frame replaces a lost one
		}
	}
}

var errClosed = errors.New("browser closed")

func (c *cdp) call(ctx context.Context, session, method string, params any) (json.RawMessage, error) {
	p, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	if params == nil {
		p = []byte("{}")
	}
	c.mu.Lock()
	c.next++
	id := c.next
	ch := make(chan cdpMsg, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	b, _ := json.Marshal(cdpMsg{ID: id, Method: method, Params: p, SessionID: session})
	c.wmu.Lock()
	if d, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		d.SetWriteDeadline(time.Now().Add(5 * time.Second)) // a hung Chrome cannot block us
	}
	_, err = c.w.Write(append(b, 0))
	c.wmu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, errClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	select {
	case m, ok := <-ch:
		if !ok {
			return nil, errClosed
		}
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		return m.Result, nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	case <-c.done:
		return nil, errClosed
	}
}

// ---------------------------------------------------------------- the browser

type tab struct {
	target  string
	session string
	url     string
}

// Browser states shown on the page.
const (
	bIdle     = ""          // nothing open
	bOpening  = "opening"   // starting Chromium
	bOpen     = "open"      // the person can sign in
	bSignedIn = "signed_in" // signed in; the browser is closed and the cookies wait for GET /cookies
	bHanded   = "handed"    // the cookies went to the hosting Worker, once
	bClosed   = "closed"    // closed without a sign-in (by the person, idle, or a limit)
	bFailed   = "failed"    // Chromium could not start or stopped by itself
)

// Why a window closed, as codes the app translates (never free text).
const (
	nPerson  = "closed_by_person"
	nIdle    = "idle"
	nLimit   = "limit"
	nCrashed = "crashed"
	nLaunch  = "launch_failed"
	nClosed  = "closed"
	nExpired = "cookies_expired"
)

type browser struct {
	mu       sync.Mutex
	state    string
	note     string
	c        *cdp
	chrome   *exec.Cmd
	xvfb     *exec.Cmd
	profile  string
	tabs     []*tab // attached pages, oldest first
	active   string // the session whose picture is shown and who gets input
	frame    []byte
	seq      int64
	fw, fh   float64 // the shown page's size in CSS px, from the frame metadata
	newFrame chan struct{}
	lastUse  time.Time
	cancel   context.CancelFunc
	gen      int
	pipes    []*os.File        // our ends of the DevTools pipe, closed at cleanup
	alive    bool              // a run (launch → cleanup) is still going; no new window until it has fully ended
	streak   int               // looks in a row that found the person signed in
	signed   map[string]string // the five cookies, between the sign-in and GET /cookies only
}

var br = &browser{newFrame: make(chan struct{})}

func (b *browser) view() (string, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state, b.note
}

func (b *browser) touch() {
	b.mu.Lock()
	b.lastUse = time.Now()
	b.mu.Unlock()
}

// start opens Chromium on the start page. One at a time, and not while a run is going.
func (b *browser) start() (int, string) {
	b.mu.Lock()
	if b.state == bOpening || b.state == bOpen {
		b.mu.Unlock()
		return http.StatusOK, "already open"
	}
	if b.state == bSignedIn || b.state == bHanded { // one sign-in per container
		b.mu.Unlock()
		return http.StatusConflict, "signed in"
	}
	if b.alive { // the last window is closed but Chrome, Xvfb or its profile are not gone yet
		b.mu.Unlock()
		return http.StatusConflict, "The last sign-in window is still closing. Try again in a few seconds."
	}
	b.alive = true
	b.gen++
	gen := b.gen
	b.state, b.note = bOpening, ""
	b.tabs, b.active, b.frame, b.lastUse, b.streak = nil, "", nil, time.Now(), 0
	b.seq++ // a new window never shows the old picture
	ctx, cancel := context.WithTimeout(context.Background(), maxOpen)
	b.cancel = cancel
	b.mu.Unlock()
	go b.run(ctx, gen)
	return http.StatusAccepted, ""
}

// close shuts Chromium if it is open, with the state and words to show.
func (b *browser) close(state, note string) {
	b.mu.Lock()
	if b.state != bOpening && b.state != bOpen {
		b.mu.Unlock()
		return
	}
	b.state, b.note = state, note
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	say("browser_closed", note)
}

// say logs one fixed event and a fixed code: never a URL, cookie, key or page text.
func say(event, code string) { log.Printf(`{"event":%q,"code":%q}`, event, code) }

func (b *browser) setLocked(gen int, f func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen == gen {
		f()
	}
}

func (b *browser) run(ctx context.Context, gen int) {
	defer b.cleanup(gen)
	if err := b.launch(gen); err != nil {
		b.setLocked(gen, func() { b.state, b.note = bFailed, nLaunch })
		say("browser_failed", nLaunch)
		return
	}
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return
	}
	if _, err := c.call(ctx, "", "Target.setDiscoverTargets", map[string]any{"discover": true}); err != nil {
		b.setLocked(gen, func() { b.state, b.note = bFailed, nLaunch })
		say("browser_failed", nLaunch)
		return
	}
	// Attach the page Chromium opened with the start URL.
	if raw, err := c.call(ctx, "", "Target.getTargets", nil); err == nil {
		var r struct {
			TargetInfos []struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
				URL      string `json:"url"`
			} `json:"targetInfos"`
		}
		json.Unmarshal(raw, &r)
		for _, t := range r.TargetInfos {
			if t.Type == "page" {
				b.attach(ctx, gen, t.TargetID, t.URL)
			}
		}
	}
	b.setLocked(gen, func() { b.state = bOpen })
	say("browser_open", "")

	watch := time.NewTicker(watchEvery)
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			b.setLocked(gen, func() {
				if b.state == bOpen || b.state == bOpening {
					b.state, b.note = bClosed, nLimit
				}
			})
			return
		case <-c.done:
			b.setLocked(gen, func() {
				if b.state == bOpen || b.state == bOpening {
					b.state, b.note = bFailed, nCrashed
				}
			})
			return
		case ev := <-c.events:
			b.event(ctx, gen, ev)
		case <-watch.C:
			b.mu.Lock()
			idle := time.Since(b.lastUse) > idleClose
			b.mu.Unlock()
			if idle {
				b.close(bClosed, nIdle)
				continue
			}
			if b.checkSignedIn(ctx, gen) {
				return
			}
		}
	}
}

// launch starts Xvfb (in the image) and Chromium with the DevTools pipe on fds 3 and 4.
func (b *browser) launch(gen int) error {
	profile, err := os.MkdirTemp("", "signin-profile-")
	if err != nil {
		return err
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "BROWSER_ADMIN_TOKEN=") { // the browser never sees the admin token
			env = append(env, kv)
		}
	}
	var xvfb *exec.Cmd
	if useXvfb && !headlessTest {
		// A killed Xvfb leaves its socket and lock behind; without this the
		// wait below would see the old socket and start Chromium too early.
		os.Remove("/tmp/.X11-unix/X99")
		os.Remove("/tmp/.X99-lock")
		xvfb = exec.Command("Xvfb", ":99", "-screen", "0", "1280x1024x24", "-nolisten", "tcp")
		xvfb.Env = env
		if err := xvfb.Start(); err != nil {
			os.RemoveAll(profile)
			return fmt.Errorf("xvfb: %w", err)
		}
		for i := 0; i < 50; i++ { // wait for the display socket
			if _, err := os.Stat("/tmp/.X11-unix/X99"); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		env = append(env, "DISPLAY=:99")
	}
	args := []string{
		"--user-data-dir=" + profile,
		"--no-first-run",
		"--no-default-browser-check",
		"--remote-debugging-pipe",
		"--window-position=0,0",
		"--window-size=" + strconv.Itoa(winW) + "," + strconv.Itoa(winH),
		"--disable-dev-shm-usage", // the container's /dev/shm is small
		"--password-store=basic",  // no system keyring in the container; nothing is saved in a throwaway profile anyway
	}
	if noSandbox {
		args = append(args, "--no-sandbox")
	}
	if headlessTest {
		args = append(args, "--headless=new") // the local test against fake pages only, never in the image
	}
	args = append(args, startURL)
	// os.Pipe returns (read end, write end). Chrome reads commands on fd 3 and
	// writes answers and events on fd 4.
	undo := func() {
		if xvfb != nil {
			xvfb.Process.Kill()
			xvfb.Wait()
		}
		os.RemoveAll(profile)
	}
	toChromeR, toChromeW, err := os.Pipe()
	if err != nil {
		undo()
		return err
	}
	fromChromeR, fromChromeW, err := os.Pipe()
	if err != nil {
		toChromeR.Close()
		toChromeW.Close()
		undo()
		return err
	}
	cmd := exec.Command(browserBin, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // cleanup stops Chrome's helpers with it
	cmd.ExtraFiles = []*os.File{toChromeR, fromChromeW}   // fd 3, fd 4
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{toChromeR, toChromeW, fromChromeR, fromChromeW} {
			f.Close()
		}
		undo()
		return fmt.Errorf("chromium: %w", err)
	}
	toChromeR.Close()
	fromChromeW.Close()
	c := newCDP(fromChromeR, toChromeW)
	b.setLocked(gen, func() {
		b.c, b.chrome, b.xvfb, b.profile, b.pipes = c, cmd, xvfb, profile, []*os.File{toChromeW, fromChromeR}
	})
	return nil
}

// cleanup always runs at the end of run. While a run is alive start refuses,
// so gen cannot change under it; it kills what this run started and only then
// lets a new window open.
func (b *browser) cleanup(gen int) {
	b.mu.Lock()
	c, chrome, xvfb, profile, pipes := b.c, b.chrome, b.xvfb, b.profile, b.pipes
	b.c, b.chrome, b.xvfb, b.profile, b.pipes = nil, nil, nil, "", nil
	b.tabs, b.active, b.frame = nil, "", nil
	b.seq++
	if b.state == bOpen || b.state == bOpening {
		b.state, b.note = bClosed, nClosed
	}
	ch := b.newFrame
	b.newFrame = make(chan struct{})
	b.mu.Unlock()
	close(ch) // wake any waiting frame request
	if c != nil {
		c.call(context.Background(), "", "Browser.close", nil)
	}
	if chrome != nil {
		done := make(chan struct{})
		go func() { chrome.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			chrome.Process.Kill()
			<-done
		}
		syscall.Kill(-chrome.Process.Pid, syscall.SIGKILL) // any helper left in Chrome's group
	}
	for _, f := range pipes {
		f.Close()
	}
	if xvfb != nil {
		xvfb.Process.Signal(syscall.SIGTERM) // lets Xvfb remove its socket and lock
		done := make(chan struct{})
		go func() { xvfb.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			xvfb.Process.Kill()
			<-done
		}
	}
	if profile != "" {
		os.RemoveAll(filepath.Clean(profile)) // the facebook.com cookies on disk go with it
	}
	b.mu.Lock()
	b.alive = false
	b.mu.Unlock()
	say("browser_cleaned", "")
}

func (b *browser) attach(ctx context.Context, gen int, target, u string) {
	b.mu.Lock()
	c := b.c
	if c == nil || b.gen != gen {
		b.mu.Unlock()
		return
	}
	for _, t := range b.tabs {
		if t.target == target {
			b.mu.Unlock()
			return
		}
	}
	b.mu.Unlock()
	raw, err := c.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": target, "flatten": true})
	if err != nil {
		return
	}
	var r struct {
		SessionID string `json:"sessionId"`
	}
	json.Unmarshal(raw, &r)
	if r.SessionID == "" {
		return
	}
	c.call(ctx, r.SessionID, "Page.enable", nil)
	b.mu.Lock()
	if b.gen != gen {
		b.mu.Unlock()
		return
	}
	b.tabs = append(b.tabs, &tab{target: target, session: r.SessionID, url: u})
	b.mu.Unlock()
	b.show(ctx, gen, r.SessionID) // a new page (Facebook's or Google's popup) is the one to show
}

// show switches the picture and the input to one page.
func (b *browser) show(ctx context.Context, gen int, session string) {
	b.mu.Lock()
	c, old := b.c, b.active
	if c == nil || b.gen != gen || old == session {
		b.mu.Unlock()
		return
	}
	b.active = session
	b.mu.Unlock()
	if old != "" {
		c.call(ctx, old, "Page.stopScreencast", nil)
	}
	c.call(ctx, session, "Page.bringToFront", nil)
	c.call(ctx, session, "Page.startScreencast", map[string]any{"format": "jpeg", "quality": 85, "everyNthFrame": 1})
}

func (b *browser) event(ctx context.Context, gen int, ev cdpMsg) {
	switch ev.Method {
	case "Page.screencastFrame":
		var p struct {
			Data      string `json:"data"`
			SessionID int64  `json:"sessionId"`
			Metadata  struct {
				DeviceWidth  float64 `json:"deviceWidth"`
				DeviceHeight float64 `json:"deviceHeight"`
			} `json:"metadata"`
		}
		if json.Unmarshal(ev.Params, &p) != nil {
			return
		}
		b.mu.Lock()
		c := b.c
		if ev.SessionID == b.active && b.gen == gen {
			if img, err := base64.StdEncoding.DecodeString(p.Data); err == nil {
				b.frame, b.fw, b.fh = img, p.Metadata.DeviceWidth, p.Metadata.DeviceHeight
				b.seq++
				close(b.newFrame)
				b.newFrame = make(chan struct{})
			}
		}
		b.mu.Unlock()
		if c != nil {
			go c.call(ctx, ev.SessionID, "Page.screencastFrameAck", map[string]any{"sessionId": p.SessionID})
		}
	case "Target.targetCreated":
		var p struct {
			TargetInfo struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
				URL      string `json:"url"`
			} `json:"targetInfo"`
		}
		if json.Unmarshal(ev.Params, &p) == nil && p.TargetInfo.Type == "page" {
			go b.attach(ctx, gen, p.TargetInfo.TargetID, p.TargetInfo.URL)
		}
	case "Target.targetInfoChanged":
		var p struct {
			TargetInfo struct {
				TargetID string `json:"targetId"`
				URL      string `json:"url"`
			} `json:"targetInfo"`
		}
		if json.Unmarshal(ev.Params, &p) == nil {
			b.mu.Lock()
			for _, t := range b.tabs {
				if t.target == p.TargetInfo.TargetID {
					t.url = p.TargetInfo.URL
				}
			}
			b.mu.Unlock()
		}
	case "Target.targetDestroyed", "Target.detachedFromTarget":
		var p struct {
			TargetID  string `json:"targetId"`
			SessionID string `json:"sessionId"`
		}
		if json.Unmarshal(ev.Params, &p) != nil {
			return
		}
		b.mu.Lock()
		wasActive := false
		keep := b.tabs[:0]
		for _, t := range b.tabs {
			if t.target == p.TargetID || (p.SessionID != "" && t.session == p.SessionID) {
				wasActive = wasActive || t.session == b.active
				continue
			}
			keep = append(keep, t)
		}
		b.tabs = keep
		var back string
		if wasActive {
			b.active = ""
			if len(b.tabs) > 0 {
				back = b.tabs[len(b.tabs)-1].session
			}
		}
		b.mu.Unlock()
		if back != "" {
			go b.show(ctx, gen, back) // a popup closed: show the page it came from
		}
	}
}

// checkSignedIn hands the session to the test run once the person is signed in.
func (b *browser) checkSignedIn(ctx context.Context, gen int) bool {
	b.mu.Lock()
	c := b.c
	var urls []string
	for _, t := range b.tabs {
		urls = append(urls, t.url)
	}
	b.mu.Unlock()
	if c == nil {
		return false
	}
	raw, err := c.call(ctx, "", "Storage.getCookies", nil)
	if err != nil {
		return false
	}
	var r struct {
		Cookies []cookie `json:"cookies"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return false
	}
	got := pickCookies(r.Cookies, cookieDomain)
	ok := signedIn(urls, got)
	streak := 0
	b.setLocked(gen, func() {
		if ok {
			b.streak++
		} else {
			b.streak = 0
		}
		streak = b.streak
	})
	if streak < 2 { // two looks in a row, 2 s apart: not a page passing through on its way to a check
		return false
	}
	b.setLocked(gen, func() {
		b.state, b.note, b.signed = bSignedIn, "", got
	})
	say("browser_signed_in", "")
	// Cookies nobody fetched do not stay: the hosting Worker takes them within seconds.
	time.AfterFunc(cookiesKept, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.state == bSignedIn && b.gen == gen {
			clear(b.signed)
			b.signed, b.state, b.note = nil, bClosed, nExpired
		}
	})
	return true // run returns: cleanup closes Chromium and deletes the profile
}

// takeCookies answers the signed-in cookies once; after it nothing in this process holds them.
func (b *browser) takeCookies() (map[string]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != bSignedIn || b.signed == nil {
		return nil, false
	}
	out := b.signed
	b.signed, b.state, b.note = nil, bHanded, ""
	return out, true
}

// ---------------------------------------------------------------- input

type input struct {
	T  string  `json:"t"`  // tap, text, key, scroll, back
	X  float64 `json:"x"`  // 0..1 across the picture
	Y  float64 `json:"y"`  // 0..1 down the picture
	S  string  `json:"s"`  // text to type
	K  string  `json:"k"`  // Backspace, Enter, Tab
	DY float64 `json:"dy"` // scroll, CSS px, positive = down
}

type keyDef struct {
	typ  string
	code int
	text string
}

var keys = map[string]keyDef{
	"Backspace": {"rawKeyDown", 8, ""},
	"Tab":       {"rawKeyDown", 9, ""},
	"Enter":     {"keyDown", 13, "\r"},
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// do passes one of the person's own taps or keys to the page they are looking at.
func (b *browser) do(ctx context.Context, in input) error {
	b.mu.Lock()
	c, s, fw, fh, state := b.c, b.active, b.fw, b.fh, b.state
	b.lastUse = time.Now()
	b.mu.Unlock()
	if state != bOpen || c == nil || s == "" {
		return errors.New("the sign-in window is not open")
	}
	if fw == 0 || fh == 0 {
		fw, fh = winW, winH
	}
	x, y := clamp01(in.X)*fw, clamp01(in.Y)*fh
	mouse := func(typ string, extra map[string]any) error {
		p := map[string]any{"type": typ, "x": x, "y": y}
		for k, v := range extra {
			p[k] = v
		}
		_, err := c.call(ctx, s, "Input.dispatchMouseEvent", p)
		return err
	}
	switch in.T {
	case "tap":
		if err := mouse("mouseMoved", nil); err != nil {
			return err
		}
		if err := mouse("mousePressed", map[string]any{"button": "left", "buttons": 1, "clickCount": 1}); err != nil {
			return err
		}
		return mouse("mouseReleased", map[string]any{"button": "left", "buttons": 0, "clickCount": 1})
	case "scroll":
		dy := in.DY
		if dy > 2000 {
			dy = 2000
		} else if dy < -2000 {
			dy = -2000
		}
		return mouse("mouseWheel", map[string]any{"deltaX": 0, "deltaY": dy})
	case "text":
		if in.S == "" || len([]rune(in.S)) > maxTextInput {
			return errors.New("text must be 1 to 500 characters")
		}
		_, err := c.call(ctx, s, "Input.insertText", map[string]any{"text": in.S})
		return err
	case "key":
		k, ok := keys[in.K]
		if !ok {
			return errors.New("unknown key")
		}
		down := map[string]any{"type": k.typ, "key": in.K, "code": in.K, "windowsVirtualKeyCode": k.code, "nativeVirtualKeyCode": k.code}
		if k.text != "" {
			down["text"] = k.text
			down["unmodifiedText"] = k.text
		}
		if _, err := c.call(ctx, s, "Input.dispatchKeyEvent", down); err != nil {
			return err
		}
		_, err := c.call(ctx, s, "Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": in.K, "code": in.K, "windowsVirtualKeyCode": k.code, "nativeVirtualKeyCode": k.code})
		return err
	case "back":
		raw, err := c.call(ctx, s, "Page.getNavigationHistory", nil)
		if err != nil {
			return err
		}
		var h struct {
			CurrentIndex int `json:"currentIndex"`
			Entries      []struct {
				ID int `json:"id"`
			} `json:"entries"`
		}
		json.Unmarshal(raw, &h)
		if h.CurrentIndex < 1 || h.CurrentIndex >= len(h.Entries) {
			return nil
		}
		_, err = c.call(ctx, s, "Page.navigateToHistoryEntry", map[string]any{"entryId": h.Entries[h.CurrentIndex-1].ID})
		return err
	}
	return errors.New("unknown input")
}

// ---------------------------------------------------------------- routes

func browserRoutes(m *http.ServeMux, api func(http.HandlerFunc) http.HandlerFunc) {
	// POST /browser/start — open the sign-in window.
	m.HandleFunc("/browser/start", api(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		code, msg := br.start()
		w.WriteHeader(code)
		io.WriteString(w, msg)
	}))

	// GET /browser/frame?after=N — the newest picture after N, waiting up to
	// 8 s for one; 204 when none came. X-Seq, X-State on every answer.
	m.HandleFunc("/browser/frame", api(func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		br.touch()
		deadline := time.NewTimer(frameWait)
		defer deadline.Stop()
		for {
			br.mu.Lock()
			seq, img, state, wait := br.seq, br.frame, br.state, br.newFrame
			br.mu.Unlock()
			w.Header().Set("X-State", state)
			w.Header().Set("X-Seq", strconv.FormatInt(seq, 10))
			if seq > after && img != nil {
				w.Header().Set("Content-Type", "image/jpeg")
				w.Write(img)
				return
			}
			if state != bOpen && state != bOpening {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			select {
			case <-wait:
			case <-deadline.C:
				w.WriteHeader(http.StatusNoContent)
				return
			case <-r.Context().Done():
				return
			}
		}
	}))

	// POST /browser/input — one tap, scroll, typed text or key, as JSON.
	m.HandleFunc("/browser/input", api(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var in input
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := br.do(r.Context(), in); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	// POST /browser/close — close the sign-in window without signing in.
	m.HandleFunc("/browser/close", api(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		br.close(bClosed, nPerson)
		w.WriteHeader(http.StatusNoContent)
	}))

	// GET /browser/state — the window's state and why it closed, as codes.
	m.HandleFunc("/browser/state", api(func(w http.ResponseWriter, r *http.Request) {
		state, note := br.view()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"state": state, "note": note})
	}))

	// GET /cookies — the hosting Worker's one fetch of the signed-in cookies; 404 before a sign-in and after the fetch.
	m.HandleFunc("/cookies", api(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		got, ok := br.takeCookies()
		if !ok {
			http.Error(w, "none", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"cookies": got})
		clear(got)
	}))
}
