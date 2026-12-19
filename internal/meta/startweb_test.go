package meta

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// T368: only the five facebook.com cookies, with the required three, are taken, and nothing is asked before.
func TestStartWebRefusesOtherOrMissingCookiesBeforeAnyRequest(t *testing.T) {
	t.Parallel()
	for name, values := range map[string]map[string]string{
		"no xs":        {"c_user": me, "datr": "d"},
		"no datr":      {"c_user": me, "xs": "x"},
		"another name": {"c_user": me, "xs": "x", "datr": "d", "presence": "p"},
		"oversized":    {"c_user": me, "xs": strings.Repeat("x", 4097), "datr": "d"},
		"empty":        {},
	} {
		p, _ := testProvider(t)
		p.saved = nil
		w := &wire{answer: func(r *http.Request) (*http.Response, error) { return answer(r, http.StatusOK, "") }}
		p.made = w.plug
		if _, err := p.StartWeb(context.Background(), values); !errors.Is(err, errWebCookies) {
			t.Fatalf("%s: %v", name, err)
		}
		if w.requests() != 0 {
			t.Fatalf("%s: asked the network", name)
		}
		if _, err := p.SavedLogin(); err == nil {
			t.Fatalf("%s: signed in", name)
		}
	}
}

// T368: the session is loaded from www.facebook.com with exactly the cookies given; a refused session signs nothing in.
func TestStartWebAsksFacebookWithTheCookiesAndARefusalSignsNothingIn(t *testing.T) {
	t.Parallel()
	p, _ := testProvider(t)
	p.saved = nil
	var host, sent string
	w := &wire{answer: func(r *http.Request) (*http.Response, error) {
		host = r.URL.Host
		sent = r.Header.Get("Cookie")
		return answer(r, http.StatusFound, "", "Location", "https://www.facebook.com/login/?next=x")
	}}
	p.made = w.plug
	_, err := p.StartWeb(context.Background(), map[string]string{"c_user": me, "xs": "secret-xs", "datr": "d", "sb": "s", "fr": "f"})
	var le *provider.LoginError
	if !errors.As(err, &le) {
		t.Fatalf("want a login error, got %v", err)
	}
	if host != "www.facebook.com" {
		t.Fatalf("asked %q, want www.facebook.com", host)
	}
	for _, c := range []string{"c_user=" + me, "xs=secret-xs", "datr=d", "sb=s", "fr=f"} {
		if !strings.Contains(sent, c) {
			t.Fatalf("cookie %s not sent", c)
		}
	}
	if strings.Contains(err.Error(), "secret-xs") {
		t.Fatal("the error names a cookie value")
	}
	if _, err := p.SavedLogin(); err == nil {
		t.Fatal("a refused web session was kept")
	}
}
