// Command s2-proof is the S2 proof (T120 criterion 27). Only its owner runs
// it, on his own Mac, in the Mac's own Terminal, with his own Facebook account [O1]
// that has two-factor and an encrypted-chat PIN. The README has the commands
// and what to check before.
//
// It asks for the sign-in in this terminal, walks through the checks, makes the
// connector forget the sign-in, deletes its folder (on Ctrl-C, or when the
// window is closed, too) and writes two files: the numbers (s2-report.json)
// and the same with each part of the criterion, for reading
// (s2-report.json.md). Neither holds a text, a name, an id, a cookie or a
// code. With no "run", or when it is not started in the Mac's own Terminal, it
// does nothing. That check keeps a script from starting it by mistake; a
// program that pretends to be a terminal is not kept out by it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/meta"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/proof"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

func main() {
	os.Exit(program(os.Args[1:], proof.Options{}, func(ctx context.Context, rows map[string][]byte, v service.Vault, log *logx.Logger) (provider.Provider, error) {
		return meta.New(ctx, rows, v, log)
	}))
}

const (
	usage = "Run this yourself, in the Mac's own Terminal: s2-proof run [-report file]"
	// These two are not looked up in PATH, where something else could stand for them.
	sttyPath       = "/bin/stty"
	caffeinatePath = "/usr/bin/caffeinate"
)

// program is main, with the proof's pace and what makes the provider as arguments, so that tests run it on a fake.
func program(args []string, o proof.Options, make proof.NewProvider) int {
	proof.NoTraces()
	if len(args) == 1 && args[0] == "child" {
		if err := proof.Child(os.Stdin, os.Stdout, make); err != nil {
			return 1
		}
		return 0
	}
	if len(args) < 1 || args[0] != "run" || !terminal(os.Stdin) || !terminal(os.Stdout) || os.Getenv("TERM_PROGRAM") != "Apple_Terminal" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	home, _ := os.UserHomeDir()
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	path := flags.String("report", filepath.Join(home, "s2-report.json"), "where the report goes")
	if flags.Parse(args[1:]) != nil || flags.NArg() > 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	// Found out now, not after three hours. Nothing that is there is written over or followed.
	files := []string{*path, *path + ".md"}
	for i, name := range files {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			for _, made := range files[:i] {
				_ = os.Remove(made)
			}
			fmt.Fprintln(os.Stderr, "The report cannot be written there, or a report of that name is there already. Give another name with -report. Nothing was started.")
			return 1
		}
		_ = f.Close()
	}
	drop := func() {
		for _, name := range files {
			_ = os.Remove(name)
		}
	}
	self, err := os.Executable()
	if err != nil {
		drop()
		fmt.Fprintln(os.Stderr, "s2-proof cannot find itself")
		return 1
	}
	// Every way a person can end it from here goes through the clean-up. SIGPIPE: a closed window must not end it first.
	signal.Ignore(syscall.SIGPIPE, syscall.SIGTSTP, syscall.SIGTTOU)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer stop()
	tty, err := openTTY(os.Stdin, os.Stdout)
	if err != nil {
		drop()
		fmt.Fprintln(os.Stderr, "This terminal cannot hide what is typed. Nothing was started.")
		return 1
	}
	defer tty.restore()
	awake := exec.Command(caffeinatePath, "-dims", "-w", strconv.Itoa(os.Getpid())) // ends with this process
	if awake.Start() == nil {
		go func() { _ = awake.Wait() }()
	}
	o.Console = tty
	if o.Command == nil {
		o.Command = func() *exec.Cmd { return exec.Command(self, "child") }
	}
	o.Save = func(r *proof.Report) { save(*path, r) }
	report, err := proof.Run(ctx, o)
	if !report.Started {
		drop()
		tty.restore()
		fmt.Fprintln(os.Stderr, "Nothing was started.")
		return 1
	}
	saved := save(*path, report)
	tty.restore()
	fmt.Println(report.Summary())
	if saved {
		fmt.Println("The report: " + *path + " and " + *path + ".md")
	} else {
		fmt.Fprintln(os.Stderr, "The report could not be written. Here it is:")
		fmt.Println(string(report.JSON()))
	}
	if err != nil {
		return 1
	}
	return 0
}

// save writes the report's two files, each whole or not at all: a full disk leaves the one before.
func save(path string, r *proof.Report) bool {
	return write(path, r.JSON()) == nil && write(path+".md", r.Text()) == nil
}

func write(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".s2-report-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// terminal: a person can type or read there. Reading the settings of anything else fails (a pipe, a file, /dev/null).
func terminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	_, err = stty(f, "-g")
	return err == nil
}

func stty(f *os.File, args ...string) (string, error) {
	cmd := exec.Command(sttyPath, args...)
	cmd.Stdin = f
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// console is the owner's terminal. Its echo is off the whole time, and it hands over each key as it is typed: what is
// typed is shown from here, only while a question that shows it is open, and only up to its first Enter or other control
// key (a Tab, Escape, Ctrl-V). What a paste or a password manager types behind it is never shown, and what comes after
// such a key, up to the Enter, is no part of the answer. Ctrl-\ and Ctrl-Z do nothing, under "go run" too: they would
// end it without cleaning up.
type console struct {
	in      *os.File
	out     io.Writer
	saved   string
	lines   chan string
	failed  chan struct{}
	restore func()

	mu    sync.Mutex
	shown bool // a question that shows what is typed is open
	cut   bool // a control key came: the rest of this line is neither shown nor kept
	typed []byte
}

var errShown = errors.New("what is typed cannot be hidden")

func openTTY(in, out *os.File) (*console, error) {
	saved, err := stty(in, "-g")
	if err != nil {
		return nil, err
	}
	c := &console{in: in, out: out, saved: saved, lines: make(chan string, 64), failed: make(chan struct{})}
	c.restore = sync.OnceFunc(func() { _, _ = stty(in, saved) })
	if _, err := stty(in, "quit", "undef", "susp", "undef", "dsusp", "undef"); err != nil {
		c.restore()
		return nil, err
	}
	if err := c.hide(); err != nil {
		c.restore()
		return nil, err
	}
	go c.read()
	return c, nil
}

func (c *console) read() {
	defer close(c.failed)
	buf := make([]byte, 256)
	for {
		n, err := c.in.Read(buf)
		for _, b := range buf[:n] {
			if !c.key(b) {
				return
			}
		}
		if err != nil || n == 0 {
			return
		}
	}
}

// The keys that edit a line.
const (
	ctrlD, ctrlU      = 0x04, 0x15
	backspace, delete = 0x08, 0x7f
)

// key takes one byte. false: the input ended.
func (c *console) key(b byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch b {
	case '\n', '\r':
		if c.shown {
			fmt.Fprintln(c.out)
		}
		c.shown, c.cut = false, false
		select {
		case c.lines <- string(c.typed):
		default: // nobody asked for that much
		}
		c.typed = c.typed[:0]
	case ctrlD:
		return len(c.typed) > 0
	case backspace, delete:
		if !c.cut {
			c.erase()
		}
	case ctrlU:
		for !c.cut && len(c.typed) > 0 {
			c.erase()
		}
	default:
		if b < 0x20 { // a Tab, Escape, Ctrl-V and the like: a password may follow
			if c.shown {
				fmt.Fprintln(c.out)
			}
			c.shown, c.cut = false, true
			break
		}
		if c.cut || len(c.typed) >= 1024 {
			break
		}
		c.typed = append(c.typed, b)
		if c.shown {
			_, _ = c.out.Write([]byte{b})
		}
	}
	return true
}

func (c *console) erase() {
	if len(c.typed) == 0 {
		return
	}
	_, size := utf8.DecodeLastRune(c.typed)
	c.typed = c.typed[:len(c.typed)-size]
	if c.shown {
		_, _ = io.WriteString(c.out, "\b \b")
	}
}

// hide turns the echo off, and answers an error unless the terminal then says that it is off.
func (c *console) hide() error {
	if _, err := stty(c.in, "-echo", "-icanon", "min", "1", "time", "0"); err != nil {
		return errShown
	}
	out, err := stty(c.in, "-a")
	if err != nil || !slices.Contains(strings.Fields(out), "-echo") {
		return errShown
	}
	return nil
}

// discard throws away what was typed before the question: it is no answer to it.
func (c *console) discard(shown bool) {
	flush(c.in)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.typed, c.shown, c.cut = c.typed[:0], shown, false
	for {
		select {
		case <-c.lines:
		default:
			return
		}
	}
}

func (c *console) line() (string, error) {
	select {
	case s := <-c.lines:
		return s, nil
	case <-c.failed:
		return "", io.EOF
	}
}

func (c *console) Say(text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintln(c.out, text)
}

func (c *console) ask(text string, shown bool) (string, error) {
	if err := c.hide(); err != nil {
		return "", err // it is not asked for
	}
	c.mu.Lock()
	fmt.Fprint(c.out, text+" ")
	c.mu.Unlock()
	c.discard(shown)
	s, err := c.line()
	if !shown {
		c.Say("")
	}
	return s, err
}

func (c *console) Ask(text string) (string, error) { return c.ask(text, true) }

func (c *console) Secret(text string) (string, error) { return c.ask(text, false) }
