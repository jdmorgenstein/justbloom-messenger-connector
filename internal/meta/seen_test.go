package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/whatsmeow/types/events"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// What the S2 proof is told is what the adapter receives anyway. With and without a listener the adapter answers, emits
// and commits the same.
func TestWhatIsSeenIsOnlyToldAndChangesNothing(t *testing.T) {
	run := func(listen bool) (told []string, got []provider.Event, answers []bool, rows int) {
		p, v := testProvider(t)
		events1 := collect(t, p, true)
		if listen {
			p.OnSeen(func(what, id string) { told = append(told, what+id) })
		}
		p.handleMeta(context.Background(), &messagix.ConnectedEvent{})
		p.handleMeta(context.Background(), &messagix.ReconnectedEvent{})
		p.handleMeta(context.Background(), &messagix.TransientDisconnectEvent{Err: errors.New("x")})
		for _, ev := range []any{&events.Connected{}, &events.TemporaryBan{}, &events.Disconnected{}} {
			answers = append(answers, p.handleE2EE(ev))
		}
		return told, events1(), answers, len(v.rows)
	}
	told, got, answers, rows := run(true)
	if !slices.Equal(told, []string{SeenSocket, SeenSocketAgain, SeenSocketDown, SeenE2EE, SeenE2EEBan, SeenE2EEDown}) {
		t.Fatal(told)
	}
	none, got2, answers2, rows2 := run(false)
	if len(none) != 0 || len(got) != len(got2) || !slices.Equal(answers, answers2) || rows != rows2 {
		t.Fatal(none, got, got2, answers, answers2, rows, rows2)
	}
}

// What Facebook's answer to the inbox page means: a suspended account is one, however the library wraps it.
func TestWhatTheInboxPageRefuses(t *testing.T) {
	for err, want := range map[error]provider.LoginErrorCode{
		httpclient.ErrAccountSuspended:   provider.ErrCodeAccountSuspended,
		httpclient.ErrRateLimited:        provider.ErrCodeRateLimited,
		httpclient.ErrCheckpointRequired: provider.ErrCodeCheckpoint,
		httpclient.ErrTokenInvalidated:   provider.ErrCodeTokenInvalidated,
		errors.New("anything"):           provider.ErrCodeInboxLoadFailed,
	} {
		for _, e := range []error{err, fmt.Errorf("failed to load inbox: %w", err), fmt.Errorf("%w: %w", httpclient.ErrMaxRetriesReached, err)} {
			if code, _ := provider.LoginErrorCodeOf(mapInboxError(e)); code != want {
				t.Errorf("%v: %s", e, code)
			}
		}
	}
}
