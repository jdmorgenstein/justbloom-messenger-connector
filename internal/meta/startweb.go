package meta

// T368: a sign-in the person did on facebook.com's own page, in the remote
// sign-in browser (cmd/signinbrowser). The hosting Worker hands its five
// session cookies to the session's connector; StartWeb loads the messages page
// with them and keeps the client as the session's own, as Login does when
// Messenger Lite's sign-in finishes. Ported from the T120 QR spike's StartWeb.

import (
	"context"
	"errors"
	"strconv"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"go.mau.fi/mautrix-meta/pkg/messagix/cookies"
	"go.mau.fi/mautrix-meta/pkg/messagix/types"
)

// WebPlatform is a facebook.com session's platform (its l:login row says so, and a restore uses it).
const WebPlatform = types.Facebook

// WebCookies are the only cookie names a web sign-in carries; the first three are required.
var WebCookies = []string{"c_user", "xs", "datr", "sb", "fr"}

var errWebCookies = errors.New("meta: a web sign-in needs c_user, xs and datr, and no other cookie than sb and fr")

// validWebCookies is true when values names only WebCookies, each at most 4 KB, with the required three present.
func validWebCookies(values map[string]string) bool {
	allowed := map[string]bool{}
	for _, n := range WebCookies {
		allowed[n] = true
	}
	for k, v := range values {
		if !allowed[k] || len(v) > 4096 {
			return false
		}
	}
	return values["c_user"] != "" && values["xs"] != "" && values["datr"] != ""
}

// StartWeb signs the provider in with a facebook.com session's cookies. The
// caller clears values afterwards; nothing here logs them.
func (p *Provider) StartWeb(ctx context.Context, values map[string]string) (provider.Account, error) {
	if !validWebCookies(values) {
		return provider.Account{}, errWebCookies
	}
	next := p.newClient(WebPlatform)
	m := make(map[cookies.MetaCookieName]string, len(values))
	for k, v := range values {
		m[cookies.MetaCookieName(k)] = v
	}
	next.GetCookies().UpdateValues(m)
	clear(m)
	user, initial, err := next.LoadMessagesPage(ctx)
	if err != nil {
		return provider.Account{}, mapInboxError(err)
	}
	id := strconv.FormatInt(user.GetFBID(), 10)
	if user.GetFBID() == 0 {
		return provider.Account{}, &provider.LoginError{Code: provider.ErrCodeInboxLoadFailed}
	}
	p.mu.Lock()
	p.client, p.tasks, p.archive, p.uploads = next, next, next.GetSecureHistoryClient(), next.GetSecureHistoryClient()
	p.selfID = user.GetFBID()
	p.initial, p.signedIn = initial, true
	p.lastStep = ""
	p.saved = &login{Platform: WebPlatform, Cookies: next.GetCookies()}
	p.mu.Unlock()
	p.tellSeen(SeenInbox, id)
	return provider.Account{ID: id, Name: user.GetName()}, nil
}
