# mautrix-meta v0.2611.0 + upstream 0896a5760 (T216)

This folder is go.mau.fi/mautrix-meta v0.2611.0, copied unchanged from the Go
module zip (go.sum hash h1:QmPro7/L3okNOyM1rru7hYH94Cbqo2KcflUEGGS2P4I=), with
one upstream commit applied on top and nothing else:

  mautrix/meta 0896a5760 "e2ee-register: register without fetching ICDC (#718)",
  2026-12-04. Files: pkg/messagix/e2ee-register.go, endpoints/facebook.go,
  endpoints/instagram.go. The diff is JUSTBLOOM-0896a5760.patch.

Why: Facebook removed https://reg-e2ee.facebook.com/v2/fb_icdc_fetch, so
RegisterE2EE failed with "failed to fetch ICDC metadata: unexpected status code
404" and encrypted chats never registered. The owner's T120 window test on
2026-12-19 ran this exact build: live and encrypted connections both green.

Why not a newer version: a pseudo-version at 0896a5760 is 121 upstream commits
(114 files) past v0.2611.0, and v0.2612.0 is 217 commits (191 files), both with
large login/bloks changes. Neither was tested against our sign-in flow.

Check it: with the module cache holding v0.2611.0,
  diff -r "$(go env GOMODCACHE)/go.mau.fi/mautrix-meta@v0.2611.0" .
shows only the three patched files and these two JUSTBLOOM-* files (the module
cache's .idea folder is left out). Each patched file also starts with a two-line
"Modified 2026-12-19 for Just Bloom" comment (AGPL-3.0 section 5(a)). To leave this fork, drop the mautrix-meta replace line in
the connector's go.mod and require a mautrix-meta release that contains 0896a5760.
