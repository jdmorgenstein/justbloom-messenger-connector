package meta

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"go.mau.fi/mautrix-meta/pkg/messagix"
	"go.mau.fi/mautrix-meta/pkg/messagix/httpclient"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/socket"
	"go.mau.fi/whatsmeow/types/events"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// What Meta answers when it wants the connector to stop: a check, a limit, a
// disabled account or a sign-out, in any answer and however the libraries wrap
// it (T120 edge cases 6.3, criterion 27 "A run that was stopped"; step 3).

// stopError answers a provider.LoginError for an error that says so, and any other error unchanged.
func stopError(err error) error {
	code := stopCode(err)
	if code == "" {
		return err
	}
	return &provider.LoginError{Code: code}
}

func stopCode(err error) provider.LoginErrorCode {
	var status socket.ErrWithStatusCode
	var answer *types.ErrorResponse
	var query *types.GraphQLError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, httpclient.ErrChallengeRequired):
		return provider.ErrCodeChallenge
	case errors.Is(err, httpclient.ErrCheckpointRequired):
		return provider.ErrCodeCheckpoint
	case errors.Is(err, httpclient.ErrConsentRequired):
		return provider.ErrCodeConsent
	case errors.Is(err, httpclient.ErrTokenInvalidated), errors.Is(err, messagix.ErrICDCUnauthorized):
		return provider.ErrCodeTokenInvalidated
	case errors.Is(err, httpclient.ErrAccountSuspended):
		return provider.ErrCodeAccountSuspended
	case errors.Is(err, httpclient.ErrRateLimited), errors.Is(err, whatsmeow.ErrIQRateOverLimit):
		return provider.ErrCodeRateLimited
	case errors.As(err, &status) && status.StatusCode == 429, strings.HasSuffix(err.Error(), "unexpected status code 429"), strings.Contains(err.Error(), "status code 101 but got 429"):
		return provider.ErrCodeRateLimited // the encrypted socket's dial, the device's registration, Lightspeed's dial
	case errors.As(err, &answer):
		path := "/" + strings.Trim(answer.RedirectPath(), "/") + "/"
		switch {
		case strings.Contains(path, "checkpoint"):
			return provider.ErrCodeCheckpoint
		case strings.Contains(path, "challenge"), strings.Contains(path, "/auth_platform/"):
			return provider.ErrCodeChallenge
		case answer.ErrorCode == types.ErrPleaseLogIn.ErrorCode, strings.HasPrefix(path, "/login"):
			return provider.ErrCodeTokenInvalidated
		case limited(answer.ErrorSummary + " " + answer.ErrorDescription):
			return provider.ErrCodeRateLimited
		}
	case errors.As(err, &query):
		switch {
		case query.RequiresReauth:
			return provider.ErrCodeTokenInvalidated
		case limited(query.Message + " " + query.Summary):
			return provider.ErrCodeRateLimited
		}
	}
	return ""
}

func limited(text string) bool { return strings.Contains(strings.ToLower(text), "rate limit") }

// refused is whether a GraphQL request was answered, and with an error.
func refused(err error) bool {
	var answer *types.ErrorResponse
	var query *types.GraphQLError
	return errors.As(err, &answer) || errors.As(err, &query)
}

// noAnswer is whether a request got no answer at all: this machine's network, or the way to Meta, was away.
func noAnswer(err error) bool {
	var lost net.Error
	return errors.Is(err, httpclient.ErrRequestFailed) || errors.Is(err, httpclient.ErrResponseReadFailed) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &lost)
}

// connectError is what a connect answers: why Meta refused, ErrUnreachable when nothing was answered, or that the inbox did not load.
func connectError(err error) error {
	if code := stopCode(err); code != "" {
		return &provider.LoginError{Code: code}
	} else if noAnswer(err) {
		return provider.ErrUnreachable
	}
	return &provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}
}

// stopWord is the needs-a-person state or the limit that an error means, or "".
func stopWord(err error) string {
	switch stopCode(err) {
	case provider.ErrCodeTokenInvalidated:
		return string(provider.StopSignedOut)
	case provider.ErrCodeChallenge, provider.ErrCodeCheckpoint, provider.ErrCodeConsent:
		return string(provider.StopCheckNeeded)
	case provider.ErrCodeAccountSuspended:
		return string(provider.StopBlocked)
	case provider.ErrCodeRateLimited:
		return wordLimited
	}
	return ""
}

const wordLimited = "rate_limited"

// stopped acts on a stop that came without a call of the session's that could answer it.
func (p *Provider) stopped(ctx context.Context, why string) {
	p.tellSeen(SeenStop, why)
	if why == wordLimited {
		go p.emit(ctx, provider.Event{Kind: provider.EventWait})
		return
	}
	go p.emit(ctx, provider.Event{Kind: provider.EventStopped, Stop: provider.StopReason(why)})
}

// refusedRow is in the vault from the encrypted connection's first 401, 415 or 418 until that connection has come up,
// so a restart does not give another reconnect (6.3).
const refusedRow = "s:refused"

// encryptedState acts on what the encrypted connection says of itself. client is the one that said it.
func (p *Provider) encryptedState(ctx context.Context, client *whatsmeow.Client, raw any) {
	switch evt := raw.(type) {
	case *events.LoggedOut:
		if evt.Reason == events.ConnectFailureMainDeviceGone || evt.Reason == events.ConnectFailureUnknownLogout {
			p.stopped(ctx, string(provider.StopSignedOut)) // 403, 406
			return
		}
		p.deviceRefused(ctx)
	case *events.ConnectFailure:
		if evt.Reason == events.ConnectFailureNotFound || evt.Reason == events.ConnectFailureClientUnknown {
			p.deviceRefused(ctx) // 415, 418
			return
		}
		go p.emit(ctx, provider.Event{Kind: provider.EventReconnect})
	case *events.StreamError:
		// The same answers on a connection that is open, where whatsmeow has no event of its own for them and would
		// connect again by itself.
		switch evt.Code {
		case "401", "415", "418":
			p.hangUp(client)
			p.deviceRefused(ctx)
		case "403", "406":
			p.hangUp(client)
			p.stopped(ctx, string(provider.StopSignedOut))
		case "402":
			p.hangUp(client)
			p.tellSeen(SeenE2EEBan, "")
			go p.emit(ctx, provider.Event{Kind: provider.EventWait})
		}
	case *events.TemporaryBan: // 402
		p.tellSeen(SeenE2EEBan, "")
		go p.emit(ctx, provider.Event{Kind: provider.EventWait, Wait: max(evt.Expire, 0)})
	case *events.CATRefreshError:
		if why := stopWord(evt.Error); why != "" {
			p.stopped(ctx, why)
			return
		}
		go p.emit(ctx, provider.Event{Kind: provider.EventReconnect})
	case *events.Connected:
		p.mu.Lock()
		stale := client != nil && client != p.e2ee
		p.mu.Unlock()
		if stale {
			return // of a connection that was closed meanwhile: it says nothing of this one
		}
		p.tellSeen(SeenE2EE, "")
		p.setRefused(ctx, false)
	case *events.Disconnected:
		p.tellSeen(SeenE2EEDown, "")
	}
}

// redial is whatsmeow's question after a dial of its own failed: whether to dial again. A stop ends it. A dial that Meta
// answered with another status is told as a break, so that the proof counts it.
func (p *Provider) redial(err error) bool {
	if why := stopWord(err); why != "" {
		p.stopped(p.alive(), why)
		return false
	}
	var status socket.ErrWithStatusCode
	if errors.As(err, &status) {
		p.tellSeen(SeenE2EEDown, "")
	}
	return true
}

// hangUp ends a connection of whatsmeow's, so that it does not connect again by itself. Not here: this is its own event.
func (p *Provider) hangUp(client *whatsmeow.Client) {
	if client != nil {
		go client.Disconnect()
	}
}

// deviceRefused: Meta does not take the device. The first time there is one full reconnect with that same device, and
// only once it is in the vault that this was the first. A second one, before the connection has come up, is a sign-out.
func (p *Provider) deviceRefused(ctx context.Context) {
	p.tellSeen(SeenE2EERefused, "")
	p.mu.Lock()
	again := p.refused
	p.mu.Unlock()
	if again {
		p.stopped(ctx, string(provider.StopSignedOut))
		return
	}
	p.setRefused(ctx, true)
	go func() {
		if p.keepRefused(ctx) {
			p.emit(ctx, provider.Event{Kind: provider.EventReconnect})
		}
	}()
}

func (p *Provider) setRefused(ctx context.Context, yes bool) {
	p.mu.Lock()
	changed := p.refused != yes || p.refusedKept != yes
	p.refused = yes
	p.mu.Unlock()
	if changed && !yes {
		go p.keepRefused(ctx)
	}
}

// keepRefused commits whether one came, as it is now, until the vault takes it.
func (p *Provider) keepRefused(ctx context.Context) bool {
	p.keeping.Lock()
	defer p.keeping.Unlock()
	for wait := 100 * time.Millisecond; ; wait = min(wait*2, 30*time.Second) {
		p.mu.Lock()
		yes, kept := p.refused, p.refusedKept
		p.mu.Unlock()
		if yes == kept {
			return true
		}
		var err error
		if yes {
			err = p.vault.Commit(ctx, map[string][]byte{refusedRow: []byte(strconv.FormatInt(time.Now().UnixMilli(), 10))}, nil)
		} else {
			err = p.vault.Commit(ctx, nil, []string{refusedRow})
		}
		if err == nil {
			p.mu.Lock()
			p.refusedKept = yes
			p.mu.Unlock()
			continue
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
}
