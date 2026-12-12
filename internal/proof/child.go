package proof

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/logx"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/service"
)

// childConfig is the first line of a child's standard input.
type childConfig struct {
	Dir     string `json:"dir"`
	Key     []byte `json:"key"`
	Admin   string `json:"admin"`
	CRM     string `json:"crm"`
	Session string `json:"session"`
	// The pace of this run: how often the counts are told, and the least time between two connections of one process.
	Heartbeat time.Duration `json:"heartbeat"`
	Reconnect time.Duration `json:"reconnect"`
	Word      string        `json:"word"`    // what this run's test texts start with
	Refused   int           `json:"refused"` // how often the encrypted connection refused the device in this run
}

// folderName starts the name of every folder of the proof. Nothing else is ever deleted.
const folderName = "justbloom-s2-"

var loopback = regexp.MustCompile(`^http://127\.0\.0\.1:[0-9]{1,5}$`)

// fit: a child takes only the proof's own arrangement, a backend on this Mac and a folder that is its user's alone.
func (c childConfig) fit() bool {
	info, err := os.Lstat(c.Dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !loopback.MatchString(c.CRM) || c.Word == "" {
		return false
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(owner.Uid) == os.Getuid()
}

// NoTraces keeps a crash from writing anything of this process to the screen or the disk.
func NoTraces() {
	debug.SetTraceback("none")
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
}

// quiet is where net/http reports a panic of a handler: nowhere.
var quiet = log.New(io.Discard, "", 0)

// reconnectPath makes the child drop its connection and make a new one, in the same process.
const reconnectPath = "/proof/reconnect"

// readPath makes the child ask Facebook for one page of the inbox, or of the archive ("?folder=archive").
const readPath = "/proof/read"

// NewProvider makes the session's provider in a child.
type NewProvider func(ctx context.Context, rows map[string][]byte, v service.Vault, log *logx.Logger) (provider.Provider, error)

// Child is one run of the real connector service over the file vault. It
// listens on 127.0.0.1 only, writes "PORT <n>" and then the allowlisted log to
// out, and ends with SIGTERM or when the parent is gone (end of input).
func Child(in io.Reader, out io.Writer, make NewProvider) error {
	lines := bufio.NewReader(in)
	first, err := lines.ReadBytes('\n')
	if err != nil {
		return errors.New("proof: no configuration")
	}
	var cfg childConfig
	if err := json.Unmarshal(first, &cfg); err != nil {
		return errors.New("proof: no configuration")
	}
	clear(first)
	// Nothing between this process and Facebook that the owner's shell may have set.
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		_ = os.Unsetenv(name)
	}
	if !cfg.fit() {
		return errors.New("proof: not a configuration of the proof")
	}
	pipe := &shared{w: out}
	logger := logx.New(pipe)
	obs := newObserver(pipe, cfg.Key, newTexts(cfg.Word))
	var mu sync.Mutex
	var current *observed
	var orphan atomic.Bool
	svc := service.New(service.Config{
		AdminToken: cfg.Admin, CRMOrigin: cfg.CRM, Log: logger,
		// The proof program keeps its PIN step (T120 R1): the owner skips it in criterion 27's run, so h and j are skipped.
		PINStep: true,
		Open: func(context.Context, string) (service.Vault, error) {
			v, err := OpenVault(cfg.Dir, cfg.Key)
			if err != nil {
				return nil, err
			}
			v.seen = obs
			return v, nil
		},
		New: func(ctx context.Context, _ string, rows map[string][]byte, v service.Vault) (provider.Provider, error) {
			p, err := make(ctx, rows, v, logger)
			if err != nil {
				return nil, err
			}
			w := observe(p, obs, cfg.Refused, func() bool {
				_, err := os.Stat(filepath.Join(cfg.Dir, refuseFile))
				return err == nil
			})
			mu.Lock()
			current = w
			mu.Unlock()
			return w, nil
		},
		// The proof reads its counts while it runs; a person is waiting for them.
		Heartbeat: cfg.Heartbeat, MinFullReconnect: cfg.Reconnect,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	// Ctrl-C is the parent's: it signs out first. And a log line for a parent that is gone must not end this before it cleaned up.
	signal.Ignore(os.Interrupt, syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	go func() {
		_, _ = io.Copy(io.Discard, lines)
		orphan.Store(true)
		stop()
	}()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != reconnectPath && r.URL.Path != readPath {
			svc.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		p := current
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+cfg.Admin {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || p == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == readPath {
			folder := provider.FolderInbox
			if r.URL.Query().Get("folder") == string(provider.FolderArchive) {
				folder = provider.FolderArchive
			}
			out, _ := p.readOn(r.Context(), folder)
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		go p.reconnect(func() { _ = os.Remove(filepath.Join(cfg.Dir, refuseFile)) })
		w.WriteHeader(http.StatusAccepted)
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, ErrorLog: quiet}
	go func() { _ = srv.Serve(ln) }()
	_, _ = fmt.Fprintf(pipe, "PORT %d\n", ln.Addr().(*net.TCPAddr).Port)
	vault, err := OpenVault(cfg.Dir, cfg.Key)
	if err != nil {
		return err
	}
	if again := filepath.Join(cfg.Dir, rereadFile); os.Remove(again) == nil {
		if err := reread(ctx, vault); err != nil {
			return err
		}
	}
	if rows, _ := vault.Load(ctx); len(rows["s:account"]) > 0 {
		svc.Restore(ctx, []string{cfg.Session})
	}
	<-ctx.Done()
	svc.Shutdown()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	if orphan.Load() && strings.HasPrefix(filepath.Base(cfg.Dir), folderName) {
		// The parent is gone without having cleaned up. Its key is gone with it, so nothing here can be opened again.
		_ = os.RemoveAll(cfg.Dir)
	}
	return nil
}

func isLog(line string) bool { return strings.HasPrefix(line, "{") }
