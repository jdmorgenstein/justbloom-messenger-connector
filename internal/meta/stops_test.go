package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/socket"
	watypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	lssocket "go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/store"
)

// libsignal makes its logger at its first use, without a lock: once, before any test runs beside another.
func init() { store.New(nil, nil).NewDevice() }

// wire stands for the network: the library's own client asks it, and nothing leaves this process.
type wire struct {
	mu     sync.Mutex
	asked  []string
	answer func(*http.Request) (*http.Response, error)
}

func (w *wire) RoundTrip(r *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.asked = append(w.asked, r.URL.Path)
	w.mu.Unlock()
	return w.answer(r)
}

func (w *wire) requests() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.asked)
}

func (w *wire) plug(c *messagix.Client) { c.GetHTTP().HTTP.Transport = w }

func answer(r *http.Request, status int, body string, headers ...string) (*http.Response, error) {
	resp := &http.Response{StatusCode: status, Request: r, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	for i := 0; i+1 < len(headers); i += 2 {
		resp.Header.Add(headers[i], headers[i+1])
	}
	return resp, nil
}

func redirect(to string) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		return answer(r, http.StatusFound, "", "Location", "https://www.facebook.com"+to)
	}
}

// whatMetaAnswers is a check, a limit, a disabled account and a sign-out as they come over the wire.
var whatMetaAnswers = map[string]struct {
	code   provider.LoginErrorCode
	answer func(*http.Request) (*http.Response, error)
}{
	"429":        {provider.ErrCodeRateLimited, func(r *http.Request) (*http.Response, error) { return answer(r, 429, "") }},
	"checkpoint": {provider.ErrCodeCheckpoint, redirect("/checkpoint/1501092823525282/")},
	"challenge":  {provider.ErrCodeChallenge, redirect("/auth_platform/codesubmit/")},
	"consent":    {provider.ErrCodeConsent, redirect("/privacy/consent/")},
	"suspended":  {provider.ErrCodeAccountSuspended, redirect("/accounts/suspended/")},
	"login":      {provider.ErrCodeTokenInvalidated, redirect("/login.php?next=x")},
	"cookie gone": {provider.ErrCodeTokenInvalidated, func(r *http.Request) (*http.Response, error) {
		return answer(r, http.StatusFound, "", "Location", "https://www.facebook.com/x", "Set-Cookie", "xs=deleted; Max-Age=-1")
	}},
}

var whatGraphQLAnswers = map[string]struct {
	code provider.LoginErrorCode
	body string
}{
	"please log in":  {provider.ErrCodeTokenInvalidated, `{"error":1357001,"errorSummary":"Not logged in"}`},
	"to a check":     {provider.ErrCodeCheckpoint, `{"error":1357004,"redirectTo":"/checkpoint/123/"}`},
	"to a challenge": {provider.ErrCodeChallenge, `{"error":5,"redirectTo":"https://www.facebook.com/challenge/1/"}`},
	"limit":          {provider.ErrCodeRateLimited, `{"errors":[{"message":"Rate limit exceeded","code":1675004}]}`},
	"sign in again":  {provider.ErrCodeTokenInvalidated, `{"errors":[{"message":"x","requires_reauth":true}]}`},
}

// online is a provider whose client asks the wire.
func online(t *testing.T, w *wire) *Provider {
	t.Helper()
	p, _ := testProvider(t)
	c := &cookies.Cookies{Platform: Mode}
	c.UpdateValues(map[cookies.MetaCookieName]string{cookies.FBCookieCUser: me, cookies.FBCookieXS: "x", cookies.MetaCookieDatr: "x"})
	p.saved.Cookies = c
	p.made = w.plug
	p.client = p.newClient(Mode)
	p.client.GetCookies().UpdateValues(c.GetAll())
	return p
}

// Security A, code review R1: what the library answers over the wire is heard in every call, by its own name.
func TestWhatMetaAnswersIsHeardInEveryCall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	calls := map[string]func(*Provider) error{
		"backup": func(p *Provider) error { return p.History().HasBackup(ctx) },
		"pin": func(p *Provider) error {
			_ = json.Unmarshal([]byte(`{"id":"1","virtual_devices":[{"device_type":"HSM","client_generated_id":"1"}]}`), &p.backup)
			_, err := p.History().SubmitPIN(ctx, "111111")
			return err
		},
		"page": func(p *Provider) error {
			p.saved.HistoryDevice = &securehistory.Device{ID: "1", BackupID: "1", MailboxRootKey: make([]byte, 32), OCMFClientState: []byte("x")}
			p.archive = &securehistory.Client{HTTP: p.client.GetHTTP(), AppID: "1", RegistrationID: "1"}
			_, err := p.History().FetchPage(ctx, provider.PageRequest{ThreadID: "1"})
			return err
		},
		"connect": func(p *Provider) error {
			if err := p.store.NewDevice().Save(ctx); err != nil {
				t.Fatal(err)
			}
			return p.Connect(ctx)
		},
	}
	check := func(name, call string, want provider.LoginErrorCode, w *wire, err error) {
		if code, _ := provider.LoginErrorCodeOf(err); code != want {
			t.Errorf("%s, %s: %v (%d requests)", call, name, err, w.requests())
		}
		if w.requests() == 0 || w.requests() > 2 { // a redirect may be followed once
			t.Errorf("%s, %s: %d requests", call, name, w.requests())
		}
	}
	for name, x := range whatMetaAnswers {
		for call, do := range calls {
			w := &wire{answer: x.answer}
			check(name, call, x.code, w, do(online(t, w)))
		}
	}
	for name, x := range whatGraphQLAnswers {
		for call, do := range calls {
			if call == "connect" {
				continue // a page, and no GraphQL answer
			}
			w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 200, x.body) }}
			check(name, call, x.code, w, do(online(t, w)))
		}
	}
	// Any other answer to the PIN is refused, and is no stop.
	w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 200, `{"error":7,"errorSummary":"x"}`) }}
	if err := calls["pin"](online(t, w)); !errors.Is(err, provider.ErrPINRefused) {
		t.Error(err)
	}
}

// Whatever the libraries wrap it in, also where no request of this test can make them.
func TestAStopIsFoundInWhateverWrapsIt(t *testing.T) {
	for _, x := range []struct {
		err  error
		want provider.LoginErrorCode
	}{
		{fmt.Errorf("x failed: %w", fmt.Errorf("%w: %w", httpclient.ErrRequestFailed, &url.Error{Op: "Get", Err: httpclient.RedirectedError{Type: httpclient.ErrConsentRequired}})), provider.ErrCodeConsent},
		{fmt.Errorf("%w: %w", httpclient.ErrMaxRetriesReached, httpclient.ErrRateLimited), provider.ErrCodeRateLimited},
		{fmt.Errorf("send: %w", whatsmeow.ErrIQRateOverLimit), provider.ErrCodeRateLimited},
		{fmt.Errorf("%w: %w", socket.ErrDialFailed, socket.ErrWithStatusCode{StatusCode: 429}), provider.ErrCodeRateLimited},
		{errors.New("dgw: failed to dial socket: expected handshake response status code 101 but got 429"), provider.ErrCodeRateLimited},
		{fmt.Errorf("failed to fetch: %w", errors.New("unexpected status code 429")), provider.ErrCodeRateLimited},
		{fmt.Errorf("x: %w", messagix.ErrICDCUnauthorized), provider.ErrCodeTokenInvalidated},
		{fmt.Errorf("graphql error in CAT query %w", &types.ErrorResponse{ErrorCode: 1, RedirectTo: "/checkpoint/"}), provider.ErrCodeCheckpoint},
		{fmt.Errorf("%w: %w", httpclient.ErrRequestFailed, &net.DNSError{Err: "no such host"}), ""},
		{errors.New("anything"), ""},
		{nil, ""},
	} {
		if got := stopCode(x.err); got != x.want {
			t.Errorf("%v: %q", x.err, got)
		}
		if x.want == "" && stopError(x.err) != x.err {
			t.Errorf("%v was changed", x.err)
		}
		if x.want != "" {
			if code, _ := provider.LoginErrorCodeOf(mapError(x.err)); code != x.want {
				t.Errorf("in a sign-in step, %v: %s", x.err, code)
			}
			p, _ := testProvider(t)
			p.tasks = &fakeTasks{answer: func(lssocket.Task) (*table.LSTable, error) { return nil, x.err }}
			listen(p)
			if _, err := p.ReadOn(context.Background(), provider.FolderInbox); err == nil {
				t.Error("no error")
			} else if code, _ := provider.LoginErrorCodeOf(err); code != x.want {
				t.Errorf("ReadOn, %v: %v", x.err, err)
			}
			lightspeedThread(p, false)
			if _, err := p.Send(context.Background(), peer, "x"); err == nil {
				t.Error("no error")
			} else if code, _ := provider.LoginErrorCodeOf(err); code != x.want {
				t.Errorf("Send, %v: %v", x.err, err)
			}
		}
	}
}

// Code review R5: a network that is away is no refusal. The library's own client asks six times, for 45 seconds.
func TestANetworkThatIsAwayIsNoRefusal(t *testing.T) {
	t.Parallel()
	w := &wire{answer: func(*http.Request) (*http.Response, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "www.facebook.com"}
	}}
	p := online(t, w)
	if err := p.store.NewDevice().Save(context.Background()); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := p.Connect(context.Background()); !errors.Is(err, provider.ErrUnreachable) || w.requests() != 6 {
		t.Fatalf("%v after %v and %d requests", err, time.Since(began), w.requests())
	}
	if err := connectError(fmt.Errorf("%w: anything", httpclient.ErrRequestFailed)); !errors.Is(err, provider.ErrUnreachable) {
		t.Fatal(err)
	}
	// A page that Meta did answer, and wrongly, is none of these.
	w = &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 400, "") }}
	p = online(t, w)
	_ = p.store.NewDevice().Save(context.Background())
	if code, _ := provider.LoginErrorCodeOf(p.Connect(context.Background())); code != provider.ErrCodeInboxLoadFailed {
		t.Fatal(code)
	}
}

// device makes one, with its rows in the vault, and whatsmeow's own client for it.
func device(t *testing.T, p *Provider) *whatsmeow.Client {
	t.Helper()
	ctx := context.Background()
	d := p.store.NewDevice()
	jid := watypes.NewJID(me, watypes.MessengerServer)
	d.ID = &jid
	d.FacebookUUID[0] = 1
	if err := d.Save(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.store.PutSession(ctx, "1:1", []byte("session")); err != nil {
		t.Fatal(err)
	}
	if err := p.store.PutBufferedEvent(ctx, [32]byte{7}, []byte("buffered"), time.Now()); err != nil {
		t.Fatal(err)
	}
	cli := whatsmeow.NewClient(d, nil)
	cli.AddEventHandlerWithSuccessStatus(func(evt any) bool { return p.handleClient(cli, evt) })
	p.mu.Lock()
	p.e2ee = cli
	p.mu.Unlock()
	return cli
}

func dRows(v *memVault) map[string][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := map[string][]byte{}
	for k, val := range v.rows {
		if strings.HasPrefix(k, "d:") {
			out[k] = val
		}
	}
	return out
}

func failure(code string) *waBinary.Node {
	return &waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{"reason": code}}
}

func streamError(code string) *waBinary.Node {
	return &waBinary.Node{Tag: "stream:error", Attrs: waBinary.Attrs{"code": code}}
}

func deviceRemoved() *waBinary.Node {
	return &waBinary.Node{Tag: "stream:error", Attrs: waBinary.Attrs{"code": "401"}, Content: []waBinary.Node{{Tag: "conflict", Attrs: waBinary.Attrs{"type": "device_removed"}}}}
}

// 6.3, criterion 12 and security C, code review R2, with whatsmeow itself: a first 401, 415 or 418 keeps every d: row,
// asks for one full reconnect, which registers no device, and a second one is a sign-out, after a restart too.
func TestTheEncryptedConnectionsRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, refuse := range map[string]func(*whatsmeow.Client){
		"401 at the connect": func(c *whatsmeow.Client) { c.DangerousInternals().HandleConnectFailure(ctx, failure("401")) },
		"401 while open":     func(c *whatsmeow.Client) { c.DangerousInternals().HandleStreamError(ctx, deviceRemoved()) },
		"415":                func(c *whatsmeow.Client) { c.DangerousInternals().HandleConnectFailure(ctx, failure("415")) },
		"418":                func(c *whatsmeow.Client) { c.DangerousInternals().HandleConnectFailure(ctx, failure("418")) },
		"401 while open, with no word of the device": func(c *whatsmeow.Client) {
			c.DangerousInternals().HandleStreamError(ctx, streamError("401"))
		},
	} {
		for _, restart := range []bool{false, true} {
			p, v := testProvider(t)
			told := &said{}
			p.OnSeen(told.add)
			got := collect(t, p, true)
			cli := device(t, p)
			rows := dRows(v)
			refuse(cli)
			eventually(t, name+": the reconnect", func() bool { return kinds(got()) == string(provider.EventReconnect) })
			if !maps.EqualFunc(rows, dRows(v), func(a, b []byte) bool { return string(a) == string(b) }) || !p.store.HasDevice() {
				t.Fatalf("%s: a d: row went: %d of %d", name, len(dRows(v)), len(rows))
			}
			if count(v, "") == 0 || v.rows[refusedRow] == nil || told.count(SeenE2EERefused) != 1 {
				t.Fatalf("%s: that one came is not kept, or not told: %v", name, told.all())
			}
			// The reconnect: the same device, and nothing is registered.
			w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 500, "") }}
			p.made = w.plug
			ended, end := context.WithCancel(ctx)
			end()
			if err := p.connectE2EE(ended, p.newClient(Mode), p.saved, false); !errors.Is(err, context.Canceled) || w.requests() != 0 || !maps.EqualFunc(rows, dRows(v), func(a, b []byte) bool { return string(a) == string(b) }) {
				t.Fatalf("%s: %v, %d requests", name, err, w.requests())
			}
			again, events2, told2 := p, got, told
			if restart {
				p.end()
				again = reopen(t, v)
				told2 = &said{}
				again.OnSeen(told2.add)
				events2 = collect(t, again, true)
				cli = device2(t, again)
			}
			refuse(cli)
			eventually(t, name+": the sign-out", func() bool {
				return strings.HasSuffix(kinds(events2()), string(provider.EventStopped)) && told2.count(SeenStop+" signed_out") == 1
			})
			if !maps.EqualFunc(rows, dRows(v), func(a, b []byte) bool { return string(a) == string(b) }) {
				t.Fatalf("%s: the second one deleted a d: row", name)
			}
		}
	}
}

// device2 is whatsmeow's client for the device that is in the vault.
func device2(t *testing.T, p *Provider) *whatsmeow.Client {
	t.Helper()
	d, err := p.store.LoadDevice()
	if err != nil {
		t.Fatal(err)
	}
	cli := whatsmeow.NewClient(d, nil)
	cli.AddEventHandlerWithSuccessStatus(func(evt any) bool { return p.handleClient(cli, evt) })
	p.mu.Lock()
	p.e2ee = cli
	p.mu.Unlock()
	return cli
}

// Once the connection has come up, the next 401 is a first one again. Only the connection there is says so.
func TestAConnectionThatCameUpForgetsTheRefusal(t *testing.T) {
	t.Parallel()
	p, v := testProvider(t)
	got := collect(t, p, true)
	cli := device(t, p)
	refuse := func() { cli.DangerousInternals().HandleConnectFailure(context.Background(), failure("401")) }
	refuse()
	eventually(t, "the reconnect", func() bool { return len(got()) == 1 })
	p.handleClient(whatsmeow.NewClient(p.store.NewDevice(), nil), &events.Connected{}) // of one that was closed
	time.Sleep(50 * time.Millisecond)
	if kept(v) == nil || !p.refused {
		t.Fatal("an old connection's word was taken")
	}
	p.handleClient(cli, &events.Connected{})
	eventually(t, "the row to go", func() bool { return kept(v) == nil })
	refuse()
	eventually(t, "another reconnect", func() bool { return kinds(got()) == "reconnect reconnect" && kept(v) != nil })
}

func kept(v *memVault) []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.rows[refusedRow]
}

// The reconnect is asked for only once the vault holds that the first one came: else a restart would give another.
func TestTheFirstRefusalIsInTheVaultBeforeTheReconnect(t *testing.T) {
	t.Parallel()
	p, v := testProvider(t)
	got := collect(t, p, true)
	cli := device(t, p)
	v.mu.Lock()
	v.fail = true
	v.mu.Unlock()
	cli.DangerousInternals().HandleConnectFailure(context.Background(), failure("401"))
	time.Sleep(250 * time.Millisecond)
	if len(got()) != 0 {
		t.Fatal("a reconnect was asked for before it was in the vault")
	}
	v.mu.Lock()
	v.fail = false
	v.mu.Unlock()
	eventually(t, "the reconnect", func() bool { return kinds(got()) == "reconnect" && kept(v) != nil })
}

// 403 and 406 are a sign-out at once. 402 is a wait of the time it gives. Any other answer is tried again.
func TestTheOtherRefusalsOfTheEncryptedConnection(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		node *waBinary.Node
		want provider.Event
		told string
	}{
		{failure("403"), provider.Event{Kind: provider.EventStopped, Stop: provider.StopSignedOut}, SeenStop + " signed_out"},
		{failure("406"), provider.Event{Kind: provider.EventStopped, Stop: provider.StopSignedOut}, SeenStop + " signed_out"},
		{&waBinary.Node{Tag: "failure", Attrs: waBinary.Attrs{"reason": "402", "code": "101", "expire": "7200"}}, provider.Event{Kind: provider.EventWait, Wait: 2 * time.Hour}, SeenE2EEBan + " "},
		{failure("402"), provider.Event{Kind: provider.EventWait}, SeenE2EEBan + " "},
		{streamError("403"), provider.Event{Kind: provider.EventStopped, Stop: provider.StopSignedOut}, SeenStop + " signed_out"},
		{streamError("406"), provider.Event{Kind: provider.EventStopped, Stop: provider.StopSignedOut}, SeenStop + " signed_out"},
		{streamError("402"), provider.Event{Kind: provider.EventWait}, SeenE2EEBan + " "},
		{failure("400"), provider.Event{Kind: provider.EventReconnect}, ""},
	} {
		p, v := testProvider(t)
		told := &said{}
		p.OnSeen(told.add)
		got := collect(t, p, true)
		cli := device(t, p)
		rows := len(dRows(v))
		if x.node.Tag == "stream:error" {
			cli.DangerousInternals().HandleStreamError(context.Background(), x.node)
		} else {
			cli.DangerousInternals().HandleConnectFailure(context.Background(), x.node)
		}
		eventually(t, "the event", func() bool { return len(got()) > 0 })
		ev := got()[0]
		if ev.Kind != x.want.Kind || ev.Stop != x.want.Stop || ev.Wait != x.want.Wait || len(dRows(v)) != rows || kept(v) != nil || x.told != "" && told.count(x.told) != 1 {
			t.Errorf("%v: %+v %v rows %d of %d", x.node.Attrs, ev, told.all(), len(dRows(v)), rows)
		}
	}
}

// A check or a limit that comes where no call of the session's waits for it: the token of the encrypted connection, the
// dial of either connection, and the upload of a sent text.
func TestAStopThatNobodyWaitsFor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, do := range map[string]func(*Provider, error){
		"token": func(p *Provider, err error) {
			p.handleE2EE(&events.CATRefreshError{Error: fmt.Errorf("failed to send request: %w", err)})
		},
		"socket": func(p *Provider, err error) { p.handleMeta(ctx, &messagix.TransientDisconnectEvent{Err: err}) },
	} {
		for lib, want := range map[error]string{httpclient.RedirectedError{Type: httpclient.ErrCheckpointRequired}: "check_needed", httpclient.ErrTokenInvalidated: "signed_out", httpclient.ErrAccountSuspended: "blocked", httpclient.ErrRateLimited: wordLimited} {
			p, _ := testProvider(t)
			told := &said{}
			p.OnSeen(told.add)
			got := collect(t, p, true)
			do(p, lib)
			eventually(t, name, func() bool { return len(got()) == 1 })
			ev := got()[0]
			if want == wordLimited && ev.Kind != provider.EventWait || want != wordLimited && (ev.Kind != provider.EventStopped || string(ev.Stop) != want) || told.count(SeenStop+" "+want) != 1 {
				t.Errorf("%s %v: %+v %v", name, lib, ev, told.all())
			}
		}
	}
	p, _ := testProvider(t)
	got := collect(t, p, true)
	p.handleE2EE(&events.CATRefreshError{Error: errors.New("x")})
	eventually(t, "a reconnect", func() bool { return kinds(got()) == "reconnect" })
}

// "Registers no device but at a sign-in": a connect that is none, in a session without a device, asks Meta for nothing.
func TestOnlyASignInRegistersADevice(t *testing.T) {
	t.Parallel()
	w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 500, "") }} // so that no socket is ever opened
	p := online(t, w)
	if code, _ := provider.LoginErrorCodeOf(p.Connect(context.Background())); code != provider.ErrCodeMissingCookies || w.requests() != 0 {
		t.Fatal(code, w.requests())
	}
	if err := p.connectE2EE(context.Background(), p.client, p.saved, false); err == nil || w.requests() != 0 {
		t.Fatal(err, w.requests())
	}
	// After a sign-in it does: the library's request for it goes out.
	p.saved.NativeSession = &types.NativeSession{}
	if err := p.connectE2EE(context.Background(), p.client, p.saved, true); err == nil || w.requests() == 0 || p.store.HasDevice() {
		t.Fatal(err, w.requests())
	}
}

// Code review "Can wait" 2 (step 7): a sign-in never takes up the device rows of an earlier one (a refused sign-in's, or
// the renewed sign-in's): they are forgotten, and the library is asked for a new device.
func TestASignInForgetsAnEarlierDeviceBeforeRegisteringItsOwn(t *testing.T) {
	t.Parallel()
	w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 500, "") }}
	p := online(t, w)
	old := p.store.NewDevice()
	if err := old.Save(context.Background()); err != nil || !p.store.HasDevice() {
		t.Fatal(err)
	}
	p.saved.NativeSession = &types.NativeSession{}
	if err := p.connectE2EE(context.Background(), p.client, p.saved, true); err == nil || w.requests() == 0 {
		t.Fatal(err, w.requests())
	}
	if p.store.HasDevice() {
		t.Fatal("the earlier device is still there")
	}
	for key := range p.store.Rows() {
		if strings.HasPrefix(key, "d:") {
			t.Fatal("an earlier row is kept:", key)
		}
	}
}

// Security D and "Can wait" 1 and 2: Close ends a connect wherever it stands, and a sign-out while the page loads is no crash.
func TestCloseEndsAConnectThatIsUnderWay(t *testing.T) {
	t.Parallel()
	for _, how := range []func(*Provider){func(p *Provider) { p.Close() }, func(p *Provider) { _, _ = p.Logout(context.Background()) }} {
		in := make(chan struct{})
		w := &wire{answer: func(r *http.Request) (*http.Response, error) {
			close(in)
			<-r.Context().Done()
			return nil, r.Context().Err()
		}}
		p := online(t, w)
		_ = p.store.NewDevice().Save(context.Background())
		done := make(chan error, 1)
		go func() { done <- p.Connect(context.Background()) }()
		<-in
		how(p)
		select {
		case err := <-done:
			if err == nil || w.requests() != 1 {
				t.Fatal(err, w.requests())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("it goes on")
		}
	}
	// Closed after the page came: neither connection is opened. (This client has no account, and would say so.)
	p := online(t, &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 500, "") }})
	_ = p.store.NewDevice().Save(context.Background())
	p.signedIn, p.initial = true, &table.LSTable{}
	ended, end := context.WithCancel(context.Background())
	end()
	if err := p.Connect(ended); !errors.Is(err, provider.ErrUnreachable) {
		t.Fatal(err)
	}
}

// What a page brought and no vault took was not answered.
func TestAPageThatWasNotTakenIsNotAnswered(t *testing.T) {
	p, v := testProvider(t)
	listen(p)
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001}}
	tbl.LSUpsertMessage = []*table.LSUpsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.p", SenderId: 200000000000001, TimestampMs: 1000, Text: "page"}}
	p.tasks = &fakeTasks{answer: func(lssocket.Task) (*table.LSTable, error) { return tbl, nil }}
	v.fail = true
	if out, err := p.ReadOn(context.Background(), provider.FolderInbox); err == nil || out.Answered {
		t.Fatalf("%v %+v", err, out)
	}
}

// said is what a listener was told.
type said struct {
	mu   sync.Mutex
	list []string
}

func (s *said) add(what, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, what+" "+id)
}

func (s *said) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.list)
}

func (s *said) count(prefix string) (n int) {
	for _, x := range s.all() {
		if strings.HasPrefix(x, prefix) {
			n++
		}
	}
	return
}

func kinds(list []provider.Event) string {
	var out []string
	for _, ev := range list {
		out = append(out, string(ev.Kind))
	}
	return strings.Join(out, " ")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it did not come: " + what)
		}
	}
}

// A restarted process knows that one came, a sign-out forgets it, and what a connect's last step answers is heard too.
func TestWhatIsKeptOfARefusal(t *testing.T) {
	t.Parallel()
	p, err := New(context.Background(), map[string][]byte{refusedRow: []byte("1")}, nil, logx.New(nil))
	if err != nil || !p.refused || !p.refusedKept {
		t.Fatal("a restart forgot it", err)
	}
	q, v := testProvider(t)
	v.rows[refusedRow] = []byte("1")
	if _, err := q.Logout(context.Background()); err != nil || kept(v) != nil {
		t.Fatal("a sign-out keeps it", err)
	}
	// The registration of a sign-in's device, refused: it is a sign-out by its name, and no socket is opened.
	w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 401, "") }}
	o := online(t, w)
	o.initial, o.signedIn, o.saved.NativeSession = nil, true, &types.NativeSession{}
	if err := o.connectE2EE(context.Background(), o.client, o.saved, true); stopCode(err) != provider.ErrCodeTokenInvalidated {
		t.Fatal(err)
	}
}

// whatsmeow's own redials of the encrypted connection: a 429 stops them, a dial Meta answered with another status is
// told as a break, and one that got no answer is neither.
func TestAnEncryptedRedialIsStoppedOrCounted(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		err   error
		again bool
		told  string
	}{
		{fmt.Errorf("%w: %w", socket.ErrDialFailed, socket.ErrWithStatusCode{StatusCode: 429}), false, SeenStop + " " + wordLimited},
		{fmt.Errorf("%w: %w", socket.ErrDialFailed, socket.ErrWithStatusCode{StatusCode: 503}), true, SeenE2EEDown + " "},
		{fmt.Errorf("%w: %w", socket.ErrDialFailed, socket.ErrWithStatusCode{StatusCode: 403}), true, SeenE2EEDown + " "},
		{fmt.Errorf("%w: %w", socket.ErrDialFailed, &net.OpError{Op: "dial", Err: errors.New("no route to host")}), true, ""},
	} {
		p, _ := testProvider(t)
		told := &said{}
		p.OnSeen(told.add)
		if p.redial(x.err) != x.again || x.told != "" && told.count(x.told) != 1 || x.told == "" && len(told.all()) != 0 {
			t.Errorf("%v: %v", x.err, told.all())
		}
	}
}

// Round-3 code review, "Can wait" 1: a first connect after a sign-in that fails before the device is saved
// leaves the sign-in fresh, so the retry may still register the device; it is not a sign-out.
func TestAFirstConnectThatFailsBeforeTheDeviceIsSavedCanBeTriedAgain(t *testing.T) {
	t.Parallel()
	p := online(t, &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, 500, "") }})
	p.signedIn, p.initial = true, &table.LSTable{}
	for i := 0; i < 2; i++ {
		err := p.Connect(context.Background())
		var login *provider.LoginError
		if err == nil || errors.As(err, &login) && login.Code == provider.ErrCodeMissingCookies || p.store.HasDevice() {
			t.Fatalf("connect %d: %v", i+1, err)
		}
		p.mu.Lock()
		fresh := p.signedIn
		p.mu.Unlock()
		if !fresh {
			t.Fatalf("connect %d forgot the sign-in before any device was saved", i+1)
		}
	}
}
