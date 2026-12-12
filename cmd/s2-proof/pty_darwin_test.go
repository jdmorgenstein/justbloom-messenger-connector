package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"

	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/proof"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

// Terminal tests of program, in a pseudo-terminal of our own. The program under test is this test binary, whose
// provider is internal/fake: the real one is not linked to anything that runs here.

const fakeVar = "JUSTBLOOM_S2_FAKE_TTY"

type fakeBook struct{ *fake.Fake }

func (fakeBook) SavedLogin() ([]byte, error) { return []byte(`{"cookie":"canary-cookie"}`), nil }

func TestMain(m *testing.M) {
	if os.Getenv(fakeVar) == "" {
		os.Exit(m.Run())
	}
	self, _ := os.Executable()
	os.Exit(program(os.Args[1:], proof.Options{Poll: 10 * time.Millisecond, TempDir: os.Getenv(fakeVar), Command: func() *exec.Cmd { return exec.Command(self, "child") }},
		func(context.Context, map[string][]byte, service.Vault, *logx.Logger) (provider.Provider, error) {
			f := fakeBook{fake.New(fake.NewClock(time.Now()))}
			f.ScriptLogin(fake.PasswordStep(), fake.ChooseStep(provider.MethodApp), fake.CodeStep(provider.CodeApp, false), fake.Done("100000000000077", "Canary Carla"))
			f.Secure().SetBackup(true)
			return f, nil
		}))
}

type pty struct {
	t      *testing.T
	fd     int
	cmd    *exec.Cmd
	mu     sync.Mutex
	closed bool
	out    bytes.Buffer
	temp   string
	report string
	done   chan error
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func open(t *testing.T) (master int, slave *os.File) {
	t.Helper()
	master, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skip("no pseudo-terminal here")
	}
	var name [128]byte
	if ioctl(master, syscall.TIOCPTYGRANT, nil) != nil || ioctl(master, syscall.TIOCPTYUNLK, nil) != nil || ioctl(master, syscall.TIOCPTYGNAME, unsafe.Pointer(&name[0])) != nil {
		t.Skip("no pseudo-terminal here")
	}
	slave, err = os.OpenFile(string(name[:bytes.IndexByte(name[:], 0)]), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminal here")
	}
	return
}

// startTTY runs the program in a terminal of its own, as the Mac's Terminal would.
func startTTY(t *testing.T, env []string, args ...string) *pty {
	t.Helper()
	master, slave := open(t)
	p := &pty{t: t, fd: master, temp: t.TempDir(), done: make(chan error, 1)}
	p.report = filepath.Join(t.TempDir(), "r.json")
	if args == nil {
		args = []string{"run", "-report", p.report}
	}
	p.cmd = exec.Command(os.Args[0], args...)
	p.cmd.Env = append(append(os.Environ(), fakeVar+"="+p.temp, "TERM_PROGRAM=Apple_Terminal"), env...)
	p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr = slave, slave, slave
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()
	_ = syscall.SetNonblock(master, true) // a read that waits would keep the terminal open after it is closed
	go func() {
		buf := make([]byte, 4096)
		for {
			p.mu.Lock()
			if p.closed {
				_ = syscall.Close(master)
				p.mu.Unlock()
				return
			}
			n, _ := syscall.Read(master, buf)
			p.out.Write(buf[:max(n, 0)])
			p.mu.Unlock()
			time.Sleep(3 * time.Millisecond)
		}
	}()
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		p.close()
	})
	return p
}

// close closes the window.
func (p *pty) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
}

func (p *pty) screen() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

func (p *pty) until(text string) {
	p.t.Helper()
	for end := time.Now().Add(15 * time.Second); !strings.Contains(p.screen(), text); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatalf("%q did not come:\n%s", text, p.screen())
		}
	}
	time.Sleep(150 * time.Millisecond) // the echo is set, and the input discarded, around the question
}

func (p *pty) send(s string) { _, _ = syscall.Write(p.fd, []byte(s)) }

func (p *pty) ended() {
	p.t.Helper()
	select {
	case <-p.done:
	case <-time.After(30 * time.Second):
		p.t.Fatalf("still running:\n%s", p.screen())
	}
}

func (p *pty) echo() bool {
	var t syscall.Termios
	if ioctl(p.fd, syscall.TIOCGETA, unsafe.Pointer(&t)) != nil {
		p.t.Fatal("no settings")
	}
	return t.Lflag&syscall.ECHO != 0
}

func (p *pty) folders() int {
	list, _ := os.ReadDir(p.temp)
	return len(list)
}

func (p *pty) toPassword() {
	p.until("Type START")
	p.send("START\n")
	p.until("NOT end-to-end encrypted")
	p.send("no\n")
	p.until("Email or username")
	p.send("canary.user@example.test\n")
	p.until("Password (not shown")
}

func (p *pty) toPIN() {
	p.toPassword()
	p.send("canary-password\n")
	p.until("How to confirm")
	p.send("app\n")
	p.until("security code (not shown")
	p.send("918273\n")
	p.until("type TEST")
	p.send("TEST\n")
	p.until("type ACCEPT")
	p.send("ACCEPT\n")
	p.until("6-digit PIN")
}

// S6, S8: the echo is off while something secret is typed, whatever way it ends the folder is gone, the echo is back,
// the report is there and the last line says that it was closed. Ctrl-\ and Ctrl-Z do nothing.
func TestEveryWayOutCleansUp(t *testing.T) {
	for name, end := range map[string]func(p *pty){
		"Ctrl-C":     func(p *pty) { p.send("\x03") },
		"SIGQUIT":    func(p *pty) { _ = p.cmd.Process.Signal(syscall.SIGQUIT) },
		"SIGTERM":    func(p *pty) { _ = p.cmd.Process.Signal(syscall.SIGTERM) },
		"SIGHUP":     func(p *pty) { _ = p.cmd.Process.Signal(syscall.SIGHUP) },
		"the window": (*pty).close,
		"Ctrl-\\ and -Z": func(p *pty) {
			p.send("\x1c\x1a\x19")
			select {
			case <-p.done:
				p.t.Error("it ended")
			case <-time.After(400 * time.Millisecond):
			}
			p.send("\x03")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := startTTY(t, nil)
			p.toPIN()
			if p.echo() || p.folders() != 1 {
				t.Fatal("before:", p.echo(), p.folders())
			}
			end(p)
			p.ended()
			if n := p.folders(); n != 0 {
				t.Fatalf("%d folders left", n)
			}
			for _, name := range []string{p.report, p.report + ".md"} {
				raw, err := os.ReadFile(name)
				info, _ := os.Stat(name)
				if err != nil || !bytes.Contains(raw, []byte("interrupted")) && !bytes.Contains(raw, []byte("Ctrl-C")) || info.Mode().Perm() != 0o600 || bytes.Contains(raw, []byte("anary")) {
					t.Fatalf("%s: %v\n%s", name, err, raw)
				}
			}
			if name == "the window" {
				return
			}
			if !p.echo() {
				t.Fatal("the echo is still off")
			}
			s := p.screen()
			if !strings.Contains(s, "S2 proof: closed.") || !strings.Contains(s, "A PASSWORD WAS GIVEN TO FACEBOOK") || strings.Contains(s, "goroutine") {
				t.Fatal(s)
			}
			for _, c := range []string{"canary-password", "918273", "canary-cookie", "100000000000077"} {
				if strings.Contains(s, c) {
					t.Fatalf("%q was on the screen", c)
				}
			}
		})
	}
}

// S6: killed with no chance to clean up. The connector ends with it and deletes the folder.
func TestAForcedKillLeavesNoFolder(t *testing.T) {
	p := startTTY(t, nil)
	p.toPIN()
	_ = p.cmd.Process.Kill()
	p.ended()
	for end := time.Now().Add(10 * time.Second); p.folders() != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the folder is still there")
		}
	}
}

// M9: an Enter, and a password, typed before the question is no answer to it, and is not shown.
func TestWhatIsTypedAheadIsNoAnswer(t *testing.T) {
	p := startTTY(t, nil)
	p.until("Type START")
	p.send("START\nno\ntyped-ahead-canary\nno\n")
	p.until("NOT end-to-end encrypted")
	time.Sleep(300 * time.Millisecond)
	if s := p.screen(); strings.Contains(s, "Email or username") {
		t.Fatal("what was typed ahead answered a question:\n" + s)
	}
	p.send("no\n")
	p.until("Email or username")
	p.send("canary.user@example.test\n")
	p.until("Password (not shown")
	p.send("half a pass") // not finished: Ctrl-C now
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(p.screen(), "half a pass") {
		t.Fatal("it was shown")
	}
	p.send("\x03")
	p.ended()
	if s := p.screen(); !strings.Contains(s, "No password was given to Facebook.") || strings.Contains(s, "half a pass") {
		t.Fatal(s)
	}
}

// S8: a terminal that will not hide what is typed is not used for anything that is secret. PATH changes nothing.
func TestAnotherSttyIsNotUsed(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"stty", "ps", "caffeinate"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\ntouch "+filepath.Join(dir, "used")+"\n[ \"$1\" = -g ] && exit 0\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p := startTTY(t, []string{"PATH=" + dir + ":" + os.Getenv("PATH")})
	p.toPassword()
	if p.echo() {
		t.Fatal("the password would be shown")
	}
	p.send("\x03")
	p.ended()
	if _, err := os.Stat(filepath.Join(dir, "used")); err == nil {
		t.Fatal("a program from PATH was used")
	}
}

// S8: when the echo cannot be turned off, the question is not asked.
func TestASecretIsNotAskedForWithTheEchoOn(t *testing.T) {
	r, w, _ := os.Pipe() // no terminal: hiding fails
	defer w.Close()
	var out bytes.Buffer
	c := &console{in: r, out: &out, lines: make(chan string, 1), failed: make(chan struct{})}
	if _, err := c.Secret("Password:"); err == nil || out.Len() != 0 {
		t.Fatal(err, out.String())
	}
}

// Only the Mac's own Terminal, with a screen: anything else starts nothing.
func TestOnlyTheMacsOwnTerminal(t *testing.T) {
	for _, env := range []string{"TERM_PROGRAM=vscode", "TERM_PROGRAM=", "TERM_PROGRAM=iTerm.app"} {
		p := startTTY(t, []string{env})
		p.ended()
		if s := p.screen(); !strings.Contains(s, "Run this yourself, in the Mac's own Terminal") || strings.Contains(s, "START") {
			t.Fatal(s)
		}
	}
	master, slave := open(t)
	defer func() { _ = syscall.Close(master) }()
	cmd := exec.Command(os.Args[0], "run", "-report", filepath.Join(t.TempDir(), "r.json"))
	cmd.Env = append(os.Environ(), fakeVar+"="+t.TempDir(), "TERM_PROGRAM=Apple_Terminal")
	cmd.Stdin = slave
	out, err := cmd.CombinedOutput() // a pipe, as with "| tee"
	if err == nil || !strings.Contains(string(out), "Run this yourself") {
		t.Fatal(err, string(out))
	}
}

// M8: the Mac is kept awake for as long as the program runs, and no longer.
func TestTheMacIsKeptAwake(t *testing.T) {
	p := startTTY(t, nil)
	p.until("Type START")
	out, _ := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(p.cmd.Process.Pid), "-f", "caffeinate -dims -w "+strconv.Itoa(p.cmd.Process.Pid)).Output()
	if strings.TrimSpace(string(out)) == "" {
		t.Fatal("nothing keeps the Mac awake")
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	p.send("no\n")
	p.ended()
	for end := time.Now().Add(5 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it is still kept awake")
		}
	}
}

// S9: nothing that is there is written over or followed, and a report that was not started leaves nothing.
func TestNoFileIsOverwritten(t *testing.T) {
	for _, which := range []string{"", ".md"} {
		for _, link := range []bool{false, true} {
			dir := t.TempDir()
			victim, report := filepath.Join(dir, "victim"), filepath.Join(dir, "r.json")
			_ = os.WriteFile(victim, []byte("precious"), 0o644)
			if link {
				_ = os.Symlink(victim, report+which)
			} else {
				_ = os.Rename(victim, report+which)
				victim = report + which
			}
			p := startTTY(t, nil, "run", "-report", report)
			p.ended()
			raw, _ := os.ReadFile(victim)
			if string(raw) != "precious" || !strings.Contains(p.screen(), "Nothing was started") {
				t.Fatalf("%q %v: %s\n%s", which, link, raw, p.screen())
			}
			if list, _ := os.ReadDir(dir); len(list) != map[bool]int{false: 1, true: 2}[link] {
				t.Fatal("a file was left")
			}
		}
	}
	p := startTTY(t, nil)
	p.until("Type START")
	p.send("no\n")
	p.ended()
	if list, _ := os.ReadDir(filepath.Dir(p.report)); len(list) != 0 || !strings.Contains(p.screen(), "Nothing was started.") || !p.echo() {
		t.Fatal(list, p.screen())
	}
}

// S9: a report is written whole or not at all. With no room for the next one, the one before stays.
func TestAFailedSaveKeepsTheLastReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	if !save(path, &proof.Report{Started: true}) {
		t.Fatal("not saved")
	}
	before, _ := os.ReadFile(path)
	_ = os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if save(path, &proof.Report{}) {
		t.Fatal("it could not be written, and it says it was")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the report before is lost")
	}
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victim, []byte("precious"), 0o644)
	_ = os.Chmod(dir, 0o700)
	_ = os.Remove(path + ".md")
	_ = os.Symlink(victim, path+".md")
	save(path, &proof.Report{})
	if raw, _ := os.ReadFile(victim); string(raw) != "precious" {
		t.Fatal("a link was followed")
	}
}

// Security E: a pasted pair, as password managers type it. The username is shown, and nothing that comes behind its Enter.
func TestAPastedPasswordIsNeverShown(t *testing.T) {
	for _, keys := range []string{"canary.user@example.test\ncanary-password\n", "canary.user@example.test\r\ncanary-password\r\n", "canary.user@example.test\ncanary-password"} {
		p := startTTY(t, nil)
		p.until("Type START")
		p.send("START\n")
		p.until("NOT end-to-end encrypted")
		p.send("no\n")
		p.until("Email or username")
		p.send(keys)
		p.until("Password (not shown")
		if s := p.screen(); strings.Contains(s, "canary-pass") || !strings.Contains(s, "canary.user@example.test") || p.echo() {
			t.Fatalf("%q: echo %v\n%s", keys, p.echo(), s)
		}
		// Only what is typed after the question is an answer to it, and it is not shown either.
		p.send("another-canary\n")
		time.Sleep(200 * time.Millisecond)
		if s := p.screen(); strings.Contains(s, "another-canary") || strings.Contains(s, "canary-pass") {
			t.Fatal(s)
		}
		p.send("\x03")
		p.ended()
		if !p.echo() || strings.Contains(p.screen(), "canary-pass") {
			t.Fatal("the terminal is not as it was")
		}
	}
}

// A line can be corrected, and nothing that a terminal acts on is sent back to it.
func TestALineCanBeCorrected(t *testing.T) {
	p := startTTY(t, nil)
	p.until("Type START")
	p.send("nonsense\x15STARX\x7fT\x1b[2J\x7f\x7f\x7f\n")
	p.until("NOT end-to-end encrypted")
	if strings.Contains(p.screen(), "\x1b[2J") {
		t.Fatal("an escape sequence was sent back")
	}
	p.send("\x03")
	p.ended()
}
