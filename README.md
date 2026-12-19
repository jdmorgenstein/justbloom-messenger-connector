# Just Bloom Messenger connector

A small Go service that keeps personal Messenger sessions for Just Bloom, a
CRM for small sellers. One process holds up to three sessions. For each, it
signs in to a Facebook account with the account owner's email or username,
password and security code; reads her one-to-one chats with people, live and,
with her Messenger PIN, from the encrypted history backup; and sends the
text replies she writes in Just Bloom. It talks to the rest of Just Bloom
only over HTTP.

It is built on [mautrix-meta](https://github.com/mautrix/meta)'s `messagix`
package, used as a library through its public API, with
[whatsmeow](https://github.com/tulir/whatsmeow) for encrypted chats. It does
not include or need a Matrix server.

## Licence

AGPL-3.0, the licence of mautrix-meta. See `LICENSE` and, for the modules it
links, `NOTICE`.

## Status

Built on `go.mau.fi/mautrix-meta v0.2611.0` (`pkg/messagix`), patched with
upstream commit 0896a5760 (encrypted-chat registration; see
`third_party/mautrix-meta/JUSTBLOOM-PATCH.md`), and the whatsmeow commit it pins. Everything is tested against a scripted fake of Meta, against
Lightspeed tables and backup pages made and encrypted by the tests, and, for
the Signal state, with real libsignal sessions. **Nothing has run against a
real Facebook account.** The code marks what only that can answer with
`unknown:`. In short:

- which sign-in steps Meta asks of a given account;
- the values of `ContactType`, so a contact counts as a person only by its
  gender and page type (a contact neither says anything about is left out);
- whether every encrypted chat has a row in the inbox; a message of one that
  has none waits in the vault, is counted, and is never imported blind;
- whether and when Meta sends again what was not acknowledged, by itself and
  after the process was killed (the proof below measures it);
- whether Meta answers the gap-fill task for every kind of chat, and sends the
  final id of a Lightspeed message the way the bridge expects;
- which shared cards are locations, calls or payments (all are stored as a
  shared post).

messagix has no call that signs a device out of Facebook. `DELETE` deletes the
device and the sign-in and answers `remoteStopped: false`, always.

## Layout

| Path | What |
|---|---|
| `internal/provider` | The connector's interface over `messagix` and whatsmeow: sign-in, connect, events, send, download, secure history, sign-out. It has no read-receipt, typing or presence method. |
| `internal/fake` | A scripted fake of that interface with an injectable clock, for every test. |
| `internal/filter` | Which threads are kept: one-to-one chats with a person, in the inbox, archive or message requests. |
| `internal/normalize` | A message as one delivery item, and the stored line for every kind that is not text or voice. |
| `internal/signin` | The sign-in state machine from Meta's steps and errors to the connector's answers. |
| `internal/logx` | The only log: allowlisted event codes, never a field. |
| `internal/meta` | The real provider over `messagix` and whatsmeow (messenger-lite sign-in, the Lightspeed socket, the encrypted-chat client, the PIN enrolment). |
| `internal/store` | whatsmeow's store over the session's vault; a decryption's changes are committed before it is acknowledged. |
| `internal/vault` | The client of the session's vault: AES-256-GCM rows under HMAC'd keys, compare-and-swap commits. |
| `internal/service` | The HTTP service: sessions, sign-in, the queue and deliveries to the backend. |
| `internal/proof`, `cmd/s2-proof` | The proof on a real account. Only its owner runs it (below). |
| `cmd/connector` | The program the container runs. |

## Build and test

Go 1.26 or later.

```sh
export GOFLAGS=-mod=readonly
go vet ./...
go test ./...
CGO_ENABLED=0 go test ./...
```

### The image

The Dockerfile needs BuildKit (`BUILDPLATFORM`, `TARGETARCH`): the build stage
runs on the builder's own platform and compiles for `linux/amd64`, because Go
is not reliable under emulation. On the Mac it is built by the BuildKit inside
the Colima VM `justbloom-qa`, since the Mac's own docker has no buildx. From
this folder:

```sh
colima start justbloom-qa
tar cf - . | colima ssh -p justbloom-qa -- sh -c 'rm -rf /tmp/messenger-connector && mkdir /tmp/messenger-connector && tar xf - -C /tmp/messenger-connector'
colima ssh -p justbloom-qa -- docker buildx build --platform linux/amd64 --load -t justbloom-messenger-connector:local /tmp/messenger-connector
colima stop justbloom-qa
```

`:local` is never pushed. The release stage tags and pushes the image.

## The proof on a real account

`cmd/s2-proof` signs in to a real Facebook account and talks to Facebook. Its
owner runs it himself. It does nothing without `run`, without a terminal for
its input and its output, in any other program than the Mac's own Terminal
(`TERM_PROGRAM`), and before he types `START`. These checks keep a script or an
assistant from starting it by mistake. They are no barrier: a program that makes
a pseudo-terminal and sets that variable gets past them.

**Before.** The owner's own account, the one he uses, with two-factor and a PIN
(T120 criterion 27, [O1]). Meta may lock or flag it, and he types that he accepts
that. It holds chats with real people: every one-to-one chat is read on this Mac
only, nothing of them leaves it but the report (counts and words from fixed
lists), and the program's folder is deleted at the end. Every test text, voice
message, edit, unsend and disappearing setting goes only to the chats under test
(with the second account and the message-request accounts), and the chat he
archives or mutes is one of them. The Mac's own Terminal in a
private window, not the Claude app's Terminal panel (Claude can read it), not a
shared or recorded screen, not `| tee`, not `script`. Plugged in, the lid open.
The code must be the reviewed one:

```sh
git status --short        # nothing
git rev-parse HEAD        # the commit you were given
caffeinate -dims go run -mod=readonly ./cmd/s2-proof run
```

**What it costs.** About four hours, about 40 connections to Facebook and 20
kill-and-restores, and Meta may check, limit, flag or lock the account. **At least 24 hours lie between
two runs**; the program cannot know and refuses nothing. For the message requests, senders
who never wrote to it; a second run needs new ones. Every run makes a sign-in
that **stays at Facebook until it is removed there by hand**: no program can end
it, and it may stay valid. The program says so before it starts and at the end,
whatever the end is.

**Two runs.** A build without step 2 (held requests) gives the first run: its
parts about requests and `requestsDropped` are `not_observed` and name step 2.
Criterion 27 passes on the second run, on the build after steps 2 to 9. Each part
of the report has the criterion's letter.

**If the last line is not `S2 proof: closed.`** it ended badly (a forced quit, a
power cut). On facebook.com remove the newest sign-in you do not recognise (the two
newest after a second sign-in), of today's time, and change the tested account's password. Type `stty sane` and
Enter if the terminal shows nothing. Delete what `ls -d $TMPDIR/justbloom-s2-*`
shows; its key was only in memory, so nobody can open it.

`internal/proof/stages.go` starts with what the owner needs; the program shows it
before `START`. In order, the proof

1. signs in (password, code or approval), shows on the screen, and nowhere else,
   which account Facebook signed in, and goes on only after the owner typed that
   it is the account he means to test (`TEST`) and that he accepts that Meta may
   lock or flag it (`ACCEPT`); with the PIN, it then reads the past chats for at most 30
   minutes, or until 8 minutes pass without a page, and measures memory and CPU;
2. watches up to two message requests before and after they are accepted;
3. measures the connector at rest while the owner watches the tested account from
   another one (a Seen mark, typing, shown as active). He is asked at rest, after
   the sends and after the restarts. Each time a text must come live afterwards,
   and he then opens the chat on his own phone and types, so that the
   other account is seen to show all three: without that control a "no" counts
   for nothing;
4. sends a text in each kind of chat, whose id the owner then proves by unsending
   it on the phone, and takes a voice message each way;
5. tries an edit, unsends and "delete for you" of received and sent messages in
   each kind of chat, a disappearing chat and a view-once photo. Unsends and
   deletes are judged at the end, after the restarts and a later message on each
   of the two connections. A "delete for you" also needs something that came
   afterwards on the very connection that was open when it was made: a push on
   Lightspeed's own stream (a chat under test that the owner archives or mutes makes one), and in an
   encrypted chat a message on the encrypted connection;
6. reads the backup again and compares the ids of what was pushed; asks Facebook
   for a further page of the inbox and then for a page of the archive
   (`internal/meta/reading.go`), and takes what comes. The library does not know
   the archive's place: it is learned from a chat under test that the owner archived, and without it
   nothing is asked. A range with no name of its own neither ends nor replaces one
   that has it;
7. makes the vault refuse one message in each kind of chat, with and without a
   `SIGKILL`, and sees whether it comes again. An encrypted one must come on an
   encrypted connection that was opened after the refusal. An unencrypted one
   came back as `sent_again` only when nothing the connector already had of that
   chat came with it on that connection, and as `recovered_by_load` otherwise;
   `missing` fails. The vault refuses for two minutes at most, whatever the owner
   does. Then 30 numbered texts (and three to spare) are sent in the unencrypted chat
   while the connector is off, and 60 and 120 more if Facebook sent them all by
   itself: at least one has to be fetched for the gap;
8. kills the connector 20 times at random moments, ends it once with `SIGTERM`,
   and stops it 5 times more in the first seconds after a start, while the owner
   sends numbers. Every number must arrive, at least one in each kind of chat
   between any two stops. A restart counts as connected only when Meta's inbox page
   named the account of the sign-in, messagix said `ConnectedEvent` and whatsmeow
   `events.Connected`; what the vault holds counts for nothing. A restart at which
   the connector asked for a second connection is not counted and made again. A
   number that did not come is named, and counts as sent unless the owner types that
   his other account does not show it;
9. waits for the connector's last counts, makes it forget the sign-in, deletes its
   folder, and asks what Facebook and the other account show. If Meta offered a way
   to confirm that was not used, it offers one more sign-in with that, after a
   typed word.

Each run has a word of its own in its test texts, and only what was sent after it
was asked for, in the chats under test, counts: what an earlier run left in the
chats and in the backup proves nothing.

**What ends it.** Ctrl-C, closing the window, `kill` and `kill -QUIT` clean up;
Ctrl-\ and Ctrl-Z do nothing while it runs. After a crash of its own it cleans up
too, and if it is killed outright the connector ends with it and deletes the folder.
Once Facebook asks for something, limits or refuses the account, the process that
heard it makes no further call to Facebook, no other is started, not even to clean
up, and no sign-in is offered. A connect that is under way ends, and so does a
question that stands open. That holds for an answer to any call, as the libraries
give it: a sign-in step, the PIN, a page, the encrypted connection's token
(`internal/meta/stops.go`). The one exception is the encrypted connection's first
401, 415 or 418 of a run: the connector's one reconnect is made, with the same
device, and counted; the second stops the run. What is on its way when a stop is
heard (a request, an acknowledgement) is not called back. The report then says first
that Facebook stopped the session, and passes nothing; a run the owner ends is
`incomplete` and passes nothing.

A network that is away is no stop by Facebook: three restarts in a row without any
answer, more than five connections the connector asks for, more than six failed
dials in a row or more than 20 breaks of the encrypted connection end the run as
one that could not connect. The child keeps these counts too, so they hold while the
owner is away. Three failed backup requests in a row end the import.

**What is typed** is shown from the program, with the terminal's echo off, and only
up to the first Enter: what a paste or a password manager sends behind it is not.

The report is written after every step, each time whole or not at all, as two files:
`~/s2-report.json` and, for reading, `~/s2-report.json.md` (`-report` gives another
place). For each part of the criterion it says pass, fail or not observed, why, and
what that depends on; then what no run can determine; then the numbers. Both hold
numbers, yes or no and sentences and words from fixed lists: no text, name, id,
cookie or code. A report that is there already is not overwritten.

How Meta sent a message cannot be seen in what reaches Just Bloom. So the child
process looks at the provider's events and at the vault's commits and tells its
parent the number of a test text, fixed words, and hashes under a key made for the
run, over a pipe. Nothing of it is written down (`internal/proof/observe.go`).
`internal/meta/seen.go` tells it what the adapter receives anyway and does not pass
on: the account of the inbox page, whether the two connections are up, and which
messages were in the inbox page, in what messagix handed over and in the answer to
a gap fetch, also a pushed one (ids only, which the child hashes), what came on the push
stream, and that Meta wants the connector to stop. With nobody listening it does
nothing, and in the connector nobody listens.

The folder is self-contained: it imports and reads nothing outside itself,
and the Dockerfile uses the folder as its whole context. The image is a
static binary (`CGO_ENABLED=0`) on a distroless base, both pinned by digest,
and runs as a non-root user.

## HTTP protocol

### Hosting to connector

The hosting Worker calls these routes with its own bearer token.

| Route | Body | Answer |
|---|---|---|
| `PUT /sessions/<uuid>` | `{deliveryToken, replaces?}` (`replaces`: the session a renewal takes the place of) | reserves the session |
| `POST /sessions/<uuid>/sign-in` | exactly one of `{step:'password',username,password}`, `{step:'choose',method}`, `{step:'code',code}`, `{step:'another_way'}`, `{step:'pin',pin}`, `{step:'skip_pin'}`, at most 1 KB | the state below |
| `GET /sessions/<uuid>` | none | `{state, methods?, codeKind?, anotherWay?, pinTriesLeft?, retryAfter?, error?, account?:{id,name}, import:{chatsDone,chatsTotal}, lastProviderAt}` |
| `POST /sessions/<uuid>/messages` | `{clientId, peerId, body}` | `{clientId, state:'accepted'\|'unknown', pendingId?}` |
| `DELETE /sessions/<uuid>` | none | `{remoteStopped}` after sign-out |

`state` is one of `starting`, `waiting_password`, `waiting_choice`,
`waiting_code`, `waiting_approval`, `connected_pin`, `ready`, `signed_out`,
`check_needed`, `blocked`, `closed`. `methods` and `codeKind` come from `app`,
`sms`, `whatsapp`, `approve`, `backup` (and `other` for `codeKind`). `error`
is a fixed code such as `wrong_password`, `wrong_code`, `loop`,
`check_needed`, `method_unsupported`, `rate_limited`, `not_approved`,
`wrong_pin`, `pin_stopped` or `other`; Meta's own text is never passed on.

A password, code or PIN is accepted only in the step that asks for it; any
other step answers 409 and passes nothing on. The second wrong password and
the third wrong code end the sign-in, as does a step Meta returns a third
time. The PIN step stops after three wrong PINs, or as soon as Meta reports
three tries or fewer left.

### Connector to Just Bloom

The connector posts to `POST /api/service/messenger/<uuid>` with the
session's delivery token. A body is one of `messages` (up to 100 items, live
or historical), `edited`, `deleted`, `sent`, `send_failed`, `state` or
`heartbeat`. An item is
`{remoteId:'<thread id>:<message id>', peerId, direction, kind, body, sentAt, name?, expiresAt?, voice?:{sha256,size,mime}}`.
Voice recordings (at most 20 MiB, `audio/mp4`, `audio/aac`, `audio/mpeg` or
`audio/ogg`) go to `POST /api/service/messenger/<uuid>/media/<sha256>`. Every
item is held in the session's encrypted vault until Just Bloom accepts it.

Every answer of that route carries `X-JustBloom-Delivery`: `ok` or the code of
the refusal. The connector acts only on an answer that has it, with the status
it belongs to; anything else came from something in between and is retried.
A `heartbeat` carries `intake:{setAside, waiting, lost, full, setAsideSince?,
waitingSince?, requestsDropped?, archiveUnread?}`, numbers, times and yes or no
only, and is posted past the queue. `archiveUnread` (Meta has not named the
archive, or it was not yet read back to the live start) is told when it changed,
until a heartbeat lands. The answers to a `ready` and to a heartbeat carry
`liveStart` and `historyStart`; the connector keeps them as `s:live` and
`s:hist` and tells the adapter before it connects. Until it has the live start,
the reading on and the gap rows of chats with no cursor wait. A history
delivery may hold several chats: each item's `remoteId` names its own. `DELETE`
answers `undelivered` too: how many messages go with the vault.

### Nothing is dropped

- Meta is acknowledged only after the vault holds the message. A Lightspeed
  frame is acknowledged when messagix's handler returns, and it returns after
  the commit (`s:in:` rows). An encrypted message is acknowledged after the
  handler's success; a failed vault commit is given to whatsmeow as its own
  buffer error, which is the one it does not acknowledge.
- A message whose chat is not known yet waits in the vault for as long as it
  takes. A stretch of a chat that Meta has and Just Bloom does not is kept as a
  `s:gap:` row until it was fetched: a range that does not reach back to the
  chat's cursor (without one, the live start), or, on a reading-on page, an
  unencrypted chat whose activity is newer than its cursor and none of whose
  messages came with the page. A gap closes only on an answer with no failed
  task that reaches back to it and brings nothing newer than the cursor.
- Reading on: after every start and full reconnect the inbox, then the archive,
  are read one page a second until each reaches the mark (`s:mark`; at first the
  live start), the archive once back to the live start (`s:archive`). A page
  that was not committed is asked for again. While a message waits for an
  encrypted chat that is not known, group 95 is read on too, back to that
  message's time.
- What Just Bloom refuses (400), finds too large (413) or whose recording it
  refuses, and what cannot be read, is set aside: an `s:aside:` row, moved out of
  the queue in one commit, counted to the operator, tried again at every start
  and once a day. What Meta sent that the adapter cannot read is set aside the
  same way and read again at the first connect after every start (also when an
  earlier connect of that start failed). A backup message that opens but cannot
  be decoded is set aside with its chat as `malformed`, its line ("could not be
  read") is stored meanwhile, and the message replaces the line once a later
  version reads it.
- The bounds: 1,000 items or 8 MiB set aside, 5,000 rows or 8 MiB waiting, 64 MiB
  queued. At a bound nothing is dropped. The queue stands still behind the item
  that cannot be set aside, or nothing more is taken from Meta, nor
  acknowledged, and the heartbeat says `full`. The adapter's own set-aside rows
  count against the same bound: at it, the Meta row is not taken (Meta sends it
  again) and a backup page waits.
- What messagix or whatsmeow drop by themselves gives the connector nothing to
  keep. Their log lines that say so are counted as `lost` (`internal/logx`).

### When Meta wants it to stop

- A check, a limit, a disabled account and a sign-out are recognised in every answer
  of the libraries (`internal/meta/stops.go`).
- The encrypted connection's 401, 415 or 418 says that Meta does not take the device.
  whatsmeow then deletes it; the connector refuses that, keeps every row of it and
  registers none (a device is registered at a sign-in only). One full reconnect is
  made with the same device, and `s:refused` keeps that until the connection has come
  up. A second one, and a 403 or 406 at once, is `signed_out`.
- A 402 (a temporary ban), and a rate limit at a connect, close the connection until
  the time Meta gives, or 30 minutes (6 hours for a second in 24 hours). `s:wait`
  keeps it over a restart.

## What it never does

- It never stores, queues, logs or returns a username, password, security
  code or PIN. They are passed once to `messagix` and dropped.
- It never sends read receipts, typing or online status. What it sends on the
  account owner's behalf is a reply she wrote and, once she entered her PIN,
  that reply's copy in her own encrypted backup. whatsmeow itself confirms to
  Meta that an encrypted message arrived, after it is stored.
- It never reads group chats, Pages, Meta AI, Marketplace, community chats,
  SMS threads or spam.

## Source

The public repository is https://github.com/jdmorgenstein/justbloom-messenger-connector.
It holds the exact code of the image that runs.
