package logx

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Canary values for every kind of secret the connector touches, in order: a
// username, a password, a security code, a PIN, a cookie, an access token, a
// session key, a delivery token, a person's name and a message text.
var canaries = []string{
	"canary.user.7Qx@example.invalid",
	"canary-pass-Zr81",
	"736104",
	"481516",
	"c_user=100000000000001; xs=canary",
	"EAAGcanaryAccessToken0123456789",
	"canary-session-key-a1b2c3",
	"canarydeliverytoken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL",
	"Ana Canary-Customer",
	"Do you have lavender? canary text",
}

func lines(t *testing.T, buf *bytes.Buffer) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, raw := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		if raw == "" {
			continue
		}
		var m map[string]string
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("line %q: %v", raw, err)
		}
		out = append(out, m)
	}
	return out
}

func TestCanariesNeverReachTheLog(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	lib := l.Library()
	for _, c := range canaries {
		l.Event(c)
		l.Reason(c, c)
		l.Reason("signin_step", c)
		l.Reason("signin_closed", "password="+c)
		l.Refusal(c, c)
		l.Refusal("Challenge", c)
		quoted, _ := json.Marshal(c)
		for _, level := range []string{"warn", c, `"` + c} {
			lvl, _ := json.Marshal(level)
			_, _ = lib.Write([]byte(`{"level":` + string(lvl) + `,"message":` + string(quoted) + `,"username":` + string(quoted) + `,"error":` + string(quoted) + `}` + "\n"))
		}
		_, _ = lib.Write([]byte(c))
		_, _ = lib.Write([]byte("not json " + c + "\n"))
	}
	out := buf.String()
	for _, c := range canaries {
		if strings.Contains(out, c) {
			t.Fatalf("log holds canary %q", c)
		}
	}
	for _, m := range lines(t, &buf) {
		for k, v := range m {
			switch k {
			case "event":
				if !strings.HasPrefix(v, prefix) || !(events[strings.TrimPrefix(v, prefix)] || v == prefix+"other") {
					t.Fatalf("event %q", v)
				}
			case "step":
				if !refusals[v] && v != "other" {
					t.Fatalf("step %q", v)
				}
			case "reason":
				if !reasons[v] && !refusals[v] {
					t.Fatalf("reason %q", v)
				}
			case "level":
				if !levels[v] && v != "other" {
					t.Fatalf("level %q", v)
				}
			default:
				t.Fatalf("field %q", k)
			}
		}
	}
}

func TestAllowlistedLines(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Event("ready")
	l.Event("nonsense")
	l.Reason("signin_closed", "not_approved")
	l.Reason("signin_closed", "")
	l.Refusal("TextCaptcha", "")
	l.Refusal("Challenge", "choose_contact_point")
	l.Refusal("Meta says", "a new step")
	_, _ = l.Library().Write([]byte(`{"level":"warn","message":"x"}` + "\n"))
	_, _ = l.Library().Write([]byte(`garbage`))
	want := strings.Join([]string{
		`{"event":"messenger_ready"}`,
		`{"event":"messenger_other"}`,
		`{"event":"messenger_signin_closed","reason":"not_approved"}`,
		`{"event":"messenger_signin_closed","reason":"other"}`,
		`{"event":"messenger_signin_refused","reason":"TextCaptcha"}`,
		`{"event":"messenger_signin_refused","reason":"Challenge","step":"choose_contact_point"}`,
		`{"event":"messenger_signin_refused","reason":"other","step":"other"}`,
		`{"event":"messenger_library_log","level":"warn"}`,
		`{"event":"messenger_library_log","level":"other"}`,
	}, "\n") + "\n"
	if buf.String() != want {
		t.Fatalf("log\n%s\nwant\n%s", buf.String(), want)
	}
}

func TestLibraryWriterReportsFullWrites(t *testing.T) {
	p := []byte(`{"level":"error","message":"secret"}`)
	n, err := New(nil).Library().Write(p)
	if n != len(p) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
}

// T65 C2: the library lines that say a message was dropped are counted, and nothing of them is kept.
func TestLibraryLossesAreCounted(t *testing.T) {
	var buf bytes.Buffer
	n := 0
	lib := New(&buf).Library(func() { n++ })
	for _, m := range []string{
		"Failed to parse table", "Encountered unknown unsupported frame, dropping with potential data loss", "Failed to unmarshal DGW frame, dropping",
		"Unexpected non-binary DGW message, dropping", "Received data frame for unknown stream", "Failed to parse message: canary text", "Unhandled encrypted message (type canary) from canary",
		"Unknown version 9 in decrypted message from canary", "Message decryption for canary panicked: canary", "Event handler panicked while handling a *events.FBMessage: canary",
		"Event handler panicked while handling a *events.UndecryptableMessage: canary",
	} {
		b, _ := json.Marshal(map[string]string{"level": "warn", "message": m})
		_, _ = lib.Write(b)
	}
	if n != 11 {
		t.Fatalf("%d counted", n)
	}
	for _, m := range []string{"Failed to send receipt for x", "Error decrypting message", "", "x Failed to parse table"} {
		b, _ := json.Marshal(map[string]string{"level": "warn", "message": m})
		_, _ = lib.Write(b)
	}
	if n != 11 || strings.Contains(buf.String(), "canary") {
		t.Fatalf("%d counted: %s", n, buf.String())
	}
}

// The fixed beginnings are the library's own words at the pinned versions: a new version that says it differently fails here.
func TestTheLossLinesAreTheLibrarysOwn(t *testing.T) {
	if len(lost) != 11 {
		t.Fatal("add the new line to this test and to the NOTICE of what is counted")
	}
	root := os.Getenv("GOMODCACHE")
	if out, err := exec.Command("go", "env", "GOMODCACHE").Output(); err == nil {
		root = strings.TrimSpace(string(out))
	}
	var all strings.Builder
	for _, f := range []string{
		"go.mau.fi/mautrix-meta@v0.2611.0/pkg/messagix/socket.go", "go.mau.fi/mautrix-meta@v0.2611.0/pkg/messagix/dgw/socket.go",
		"go.mau.fi/whatsmeow@v0.0.0-20261116172437-19d61352436f/message.go", "go.mau.fi/whatsmeow@v0.0.0-20261116172437-19d61352436f/client.go",
	} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Skip("the module cache is not here")
		}
		all.Write(b)
	}
	for _, l := range lost {
		l = strings.TrimSuffix(strings.TrimSuffix(l, "*events.FBMessage"), "*events.Undecrypta")
		if !strings.Contains(all.String(), l) {
			t.Fatalf("the library no longer says %q", l)
		}
	}
}
