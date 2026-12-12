package service

import (
	"context"
	"sync/atomic"
	"testing"
)

// T120 step 3, criterion 34: Just Bloom keeps no sign-in of a starter who lost access.

// signedInWithRows is a connected session whose vault holds a sign-in (l:login, d: rows) and rows of chats.
func signedInWithRows(t *testing.T) (*world, *Session) {
	t.Helper()
	w := newWorld(t)
	w.signIn(t)
	waitFor(t, "ready", func() bool { return w.told("ready") == 1 })
	sess := w.svc.session(session)
	rows := map[string][]byte{"l:login": []byte(`{}`), "d:device": []byte("x"), "d:sess:1": []byte("y"),
		"c:t1": []byte("1"), "s:in:t1": []byte(`{}`), "s:gap:t1": []byte(`{}`), "s:req:t2": []byte(`{}`)}
	if err := sess.vault.Commit(context.Background(), rows, nil); err != nil {
		t.Fatal(err)
	}
	return w, sess
}

func (w *world) kept(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, ok := w.vault.row(name); !ok {
			t.Errorf("%s deleted", name)
		}
	}
}

func TestAuthorityChangedDeletesTheSignInOfItsToken(t *testing.T) {
	w, sess := signedInWithRows(t)
	w.beats("authority_changed")
	sess.heartbeat()
	if !sess.stopped() {
		t.Fatal("still running")
	}
	for _, name := range []string{"l:login", "d:device", "d:sess:1"} {
		if _, ok := w.vault.row(name); ok {
			t.Errorf("%s kept", name)
		}
	}
	w.kept(t, "c:t1", "s:in:t1", "s:gap:t1", "s:req:t2", "s:account", "s:token")
}

func TestOtherStopVerdictsDeleteNoSignIn(t *testing.T) {
	for _, verdict := range []string{"channel_off", "unknown_session", "not_active"} {
		t.Run(verdict, func(t *testing.T) {
			w, sess := signedInWithRows(t)
			w.beats(verdict)
			sess.heartbeat()
			if !sess.stopped() {
				t.Fatal("still running")
			}
			w.kept(t, "l:login", "d:device", "d:sess:1")
		})
	}
}

// The same answer to the old token, arriving after a renewal's commit, deletes nothing of the new sign-in.
func TestAuthorityChangedToAnOldTokenDeletesNothing(t *testing.T) {
	w, sess := signedInWithRows(t)
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		sess.mu.Lock()
		sess.token = "renewed-token" // a renewal committed while the heartbeat of the old token was on its way
		sess.mu.Unlock()
		return 409, "authority_changed"
	}
	w.crm.mu.Unlock()
	sess.heartbeat()
	w.kept(t, "l:login", "d:device", "d:sess:1")
}

// Edge cases 7: a workspace that is not active gets 409 workspace_inactive: the client is closed, nothing in
// the vault is deleted, and the session asks again by itself and connects after the first ok.
func TestWorkspaceInactiveAsksAgainByItself(t *testing.T) {
	w, sess := signedInWithRows(t)
	before := w.connects()
	asked := w.beats("workspace_inactive", "workspace_inactive", "ok")
	sess.heartbeat()
	if sess.stopped() {
		t.Fatal("stopped")
	}
	waitFor(t, "a connect after ok", func() bool { return asked.Load() >= 3 && w.connects() > before })
	w.kept(t, "l:login", "d:device", "d:sess:1", "c:t1", "s:account", "s:token")
	sess.mu.Lock()
	up := sess.up
	sess.mu.Unlock()
	if !up {
		t.Fatal("not connected again")
	}
}

// A delivery answered workspace_inactive closes the client too, and is delivered once the workspace is back.
func TestWorkspaceInactiveToADeliveryWaitsForOk(t *testing.T) {
	w, sess := signedInWithRows(t)
	before := w.connects()
	var inactive atomic.Bool
	inactive.Store(true)
	w.crm.mu.Lock()
	w.crm.answer = func(_, body string) (int, string) {
		if inactive.Load() {
			return 409, "workspace_inactive"
		}
		return 0, ""
	}
	w.crm.mu.Unlock()
	sess.enqueue(map[string]any{"type": "state", "state": "probe"}, nil)
	waitFor(t, "the client closed", func() bool { sess.mu.Lock(); defer sess.mu.Unlock(); return !sess.up })
	if w.connects() != before {
		t.Fatal("connected while inactive")
	}
	inactive.Store(false)
	waitFor(t, "delivered and connected", func() bool { return w.told("probe") == 1 && w.connects() > before })
}
