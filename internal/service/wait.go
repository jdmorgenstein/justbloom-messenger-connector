package service

import (
	"encoding/json"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// The wait after a limit (T120 edge cases 6.3 and 8.4; step 3): after a
// temporary ban of the encrypted connection, or a rate limit at a connect, no
// connect is made before its time, also after a restart.

const waitRow = "s:wait"

// The wait when Meta gives no time: the first, and a second one in 24 hours.
const (
	firstWait  = 30 * time.Minute
	secondWait = 6 * time.Hour
)

// waiting is the s:wait row.
type waiting struct {
	Until int64 `json:"until"`
	At    int64 `json:"at"` // when the last limit came
}

// readWait reads the row at a start. One that cannot be read is 30 minutes from now.
func readWait(value []byte, now time.Time) waiting {
	var w waiting
	if json.Unmarshal(value, &w) != nil || w.Until <= 0 {
		return waiting{Until: now.Add(firstWait).UnixMilli(), At: now.UnixMilli()}
	}
	return w
}

// pause starts a wait: d, or as 8.4 when it is 0. The connection is closed, and the row committed until the vault takes it.
func (sess *Session) pause(d time.Duration) {
	now := sess.svc.cfg.Now()
	sess.mu.Lock()
	if d <= 0 {
		d = firstWait
		if sess.wait.At > 0 && now.Sub(time.UnixMilli(sess.wait.At)) < 24*time.Hour {
			d = secondWait
		}
	}
	// A wait that is longer already stays as it is.
	sess.wait = waiting{Until: max(sess.wait.Until, now.Add(d).UnixMilli()), At: now.UnixMilli()}
	row, _ := json.Marshal(sess.wait)
	sess.up = false
	sess.mu.Unlock()
	keep := func() bool { return sess.vault.Commit(sess.ctx, map[string][]byte{waitRow: row}, nil) == nil }
	ok := keep()
	sess.prov.Close()
	select {
	case sess.paused <- struct{}{}:
	default:
	}
	if !ok {
		go func() {
			for wait := 100 * time.Millisecond; sess.sleep(wait) && !keep(); wait = min(wait*2, 30*time.Second) {
			}
		}()
	}
}

// mustWait is how long no connect may be made.
func (sess *Session) mustWait() time.Duration {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return time.UnixMilli(sess.wait.Until).Sub(sess.svc.cfg.Now())
}

// waitOver waits until a connect may be made, and answers false when the session ended meanwhile.
func (sess *Session) waitOver() bool {
	for {
		d := sess.mustWait()
		if d <= 0 {
			return !sess.over()
		}
		// In steps: the clock on the wall counts, also after this machine slept.
		if !sess.sleep(min(d, sess.svc.cfg.TickEvery)) || sess.over() {
			return false
		}
	}
}

// limited is whether a connect was refused by a rate limit.
func limited(err error) bool {
	code, ok := provider.LoginErrorCodeOf(err)
	return ok && code == provider.ErrCodeRateLimited
}
