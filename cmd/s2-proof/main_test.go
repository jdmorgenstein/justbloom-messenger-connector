package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Only the owner starts the proof: with no "run", or with no terminal, it does nothing.
func TestItRefusesToStartByItself(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "s2-proof")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	for _, args := range [][]string{{}, {"run"}, {"START"}} {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = strings.NewReader("START\n") // a pipe, not a terminal
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "Run this yourself") {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	// A device that is no terminal, and an argument too many, start nothing either.
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	dir := t.TempDir()
	cmd := exec.Command(bin, "run", "-report", filepath.Join(dir, "r.json"))
	cmd.Stdin = null
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Run this yourself") {
		t.Fatalf("%v %s", err, out)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatal("a report was made")
	}
}

// What was typed before a question, with or without an Enter, is no part of its answer, and neither is what edits a line.
func TestWhatWasTypedBeforeIsNoPartOfAnAnswer(t *testing.T) {
	in, _, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	var out strings.Builder
	c := &console{in: in, out: &out, lines: make(chan string, 64), failed: make(chan struct{})}
	keys := func(s string) {
		for _, b := range []byte(s) {
			c.key(b)
		}
	}
	keys("one\nha")
	c.discard(true)
	keys("x\x7fA\u00e9\x7fb\x1b\x07\nsecret\n")
	if s, _ := c.line(); s != "Ab" || strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "ha") || strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Fatalf("%q %q", s, out.String())
	}
	c.discard(true)
	keys("wrong\x15right\n")
	if s, _ := c.line(); s != "right" {
		t.Fatalf("%q", s)
	}
	out.Reset()
	c.discard(false)
	keys("pass\n")
	if s, _ := c.line(); s != "pass" || out.String() != "" {
		t.Fatalf("%q %q", s, out.String())
	}
	if c.key(ctrlD) || !c.key('x') || !c.key(ctrlD) {
		t.Fatal("Ctrl-D ends an empty line only")
	}
}

// A password manager's auto-type (KeePassXC: {USERNAME}{TAB}{PASSWORD}{ENTER}) at the username question: nothing after
// the Tab, or after an Escape or a Ctrl-V, is shown or taken into the answer, and Backspace cannot reach back past it.
func TestAPasswordAfterAControlKeyIsNeitherShownNorKept(t *testing.T) {
	in, _, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	for name, key := range map[string]string{"tab": "\t", "escape": "\x1b", "ctrl-v": "\x16", "escape sequence": "\x1b[A"} {
		var out strings.Builder
		c := &console{in: in, out: &out, lines: make(chan string, 64), failed: make(chan struct{})}
		c.discard(true) // the username question is open
		for _, b := range []byte("spare@example.com" + key + "Hunter2Secret!\x7f\x7f\x15\n") {
			c.key(b)
		}
		s, _ := c.line()
		if s != "spare@example.com" || out.String() != "spare@example.com\n" {
			t.Errorf("%s: answer %q, screen %q", name, s, out.String())
		}
		c.discard(true) // the next question shows again, from its start
		for _, b := range []byte("next\n") {
			c.key(b)
		}
		if s, _ := c.line(); s != "next" || !strings.HasSuffix(out.String(), "next\n") {
			t.Errorf("%s: next answer %q, screen %q", name, s, out.String())
		}
	}
}
