package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/signin"
)

// What the owner reads before he types START.
const intro = `S2 proof: Just Bloom's Messenger connector against a real Facebook account.

This signs in to Facebook and talks to it. Nothing has started yet.

YOUR OWN ACCOUNT, the one you use: you chose to test on it. Meta may lock or flag it: the proof signs in with
software Facebook does not approve, makes about 40 connections and 20 kill-and-restores in four hours, and stops in
the middle of things on purpose. You will be asked to type that you accept this.

YOUR CHATS STAY ON THIS MAC. The proof reads every one-to-one chat of the account, and with the PIN its past ones
too, only on this Mac: it counts them and keeps nothing of them. Nothing of them leaves this Mac but the report,
which holds only counts and words from fixed lists, and the program's folder is deleted at the end.

ONLY THE CHATS UNDER TEST: the chats with your other account and with the message-request accounts below. Every
test text, voice message, edit, unsend and disappearing setting goes only to them, and the chat you archive or mute
is one of them. Leave every other chat alone.

AT LEAST 24 HOURS BETWEEN TWO RUNS, whatever became of the last one: no run in use connects this often. The program
cannot know when the last one was and refuses nothing. After one that Facebook stopped, you decide whether there is
another. A run that Facebook stopped, or that you end, passes nothing.

WHERE. The Mac's own Terminal, in a private window that nobody else sees. Not the Terminal panel of the Claude app
(Claude can read it), not a shared or recorded screen, not "| tee" and not "script". Plugged in, on Wi-Fi that
stays. Lock the screen if you walk away. Do not use kill, and do not close the lid.

BEFORE. This must be the reviewed code: "git status" shows nothing changed, and "git rev-parse HEAD" is the commit
you were given. If you are not sure, stop here.

THE SIGN-IN STAYS AT FACEBOOK, and may stay valid, from the moment the password was sent. The connector can
forget it on this Mac, and deletes its folder. No program can end it at Facebook: you remove it there by hand,
however this ends. The last line this program prints is
    ` + lastLine + `
If you do not see that line, it ended badly. Then, on facebook.com: remove the newest sign-in you do not recognise
(the two newest, if you signed in twice), of today's time, under Accounts Center, Password and security, Where you're logged in; change the tested account's
password; on this Mac type "stty sane" and Enter, and delete what "ls -d $TMPDIR` + folderName + `*" shows.

You need:
 - your own account, the tested account, with two-factor on (an authentication app is the cleanest) and a Messenger PIN;
 - your phone, signed in to it in Messenger;
 - another account (yours or a friend's) on another device, that writes to it, and is connected with it so that it
   can see when it is active;
 - for message requests: one account that has never written with the tested account and is not its friend,
   for an encrypted chat, and one for a chat that is not, if Messenger gives you one. Each can do this once:
   after it was accepted it is no request any more, so keep another one for a second run;
 - if you can: an unencrypted chat, an end-to-end encrypted chat that was once unencrypted;
 - about four hours. In 45 minutes of them you send a short text about every 20 seconds, and once you send 30 numbered
   texts in one go (and 60 and 120 more if Facebook loads all of them at once).

A text with a wrong number is asked about and fails nothing. You will be asked to send short texts, such as k7q 1. The word is new in every run. Send them exactly, with nothing
else in the message. Most things can be left out with skip, and are then reported as not observed. Ctrl-C ends it at
any time, writes the report as far as it got and deletes the folder. Keys pressed before a question are no answer.
The password, the code and the PIN are not shown, not written down and not kept.`

const introRequests = `
THIS IS THE FIRST RUN: this build still reads message requests (step 2 of T120's list is not built). So the part about
requests can only show how Facebook sends them. It will say not observed, and is shown in the second run, on a later
build. The other parts are shown again then too: criterion 27 passes on the second run.`

// What the owner reads at the end, however it ended.
const (
	farewellText = `A PASSWORD WAS GIVEN TO FACEBOOK, SO A SIGN-IN MAY STILL BE THERE, AND STILL BE VALID. Nothing here can end it.
On facebook.com, under Accounts Center, Password and security, Where you're logged in: remove the newest sign-in
you do not recognise, of today's time. What it is called there nobody has seen yet; write the name down. If the
folder could not be deleted, or anything above says NOT, change the tested account's password too.`
	lastLine = "S2 proof: closed."
)

func (p *run) code() int {
	p.codes++
	p.crm.expect(p.codes)
	return p.codes
}

var chatWords = [2]string{"in an end-to-end encrypted chat", "in a chat that is not end-to-end encrypted"}

// kinds are the kinds of chat there are to try.
func (p *run) kinds() []int {
	if p.r.HasPlain == No {
		return []int{0}
	}
	return []int{0, 1}
}

// await asks for one test text in one kind of chat and waits for it. In the wrong kind, from the wrong side or from
// somebody else it is asked for again. The first person who writes in a kind of chat is the one under test there.
func (p *run) await(ctx context.Context, kind int, from, after string) (int, Outcome, error) {
	for {
		n := p.code()
		o, err := p.action(ctx, fmt.Sprintf("%s, send this text %s: %s%s", from, chatWords[kind], p.text(n), after), func(c *crm) bool { return c.marks[n] != nil })
		if err != nil || o != Seen {
			return n, o, err
		}
		m := p.crm.mark(n)
		switch {
		case p.wrongChat(n, kind):
		case m.out != (from == phone):
			p.o.Console.Say("That was sent from the wrong side. " + from + ", please. (skip if that cannot be done)")
		case p.peers[kind] != "" && p.peers[kind] != m.peerID:
			p.o.Console.Say("That came in a chat with somebody else than before. Use the same chat, please. (skip if that cannot be done)")
		default:
			p.peers[kind] = m.peerID
			p.crm.bind(m.peerID)
			return n, o, nil
		}
	}
}

// wrongChat says, and tells the owner, when a test text came in the other kind of chat.
func (p *run) wrongChat(n, kind int) bool {
	m := p.crm.mark(n)
	if m == nil || m.plain == (kind == 1) {
		return false
	}
	p.o.Console.Say("That was " + chatWords[1-kind] + "; this step needs one " + chatWords[kind] + ". (skip if there is none)")
	return true
}

const (
	other = "From your other account"
	phone = "On your own phone, the tested account's"
)

// ---------------------------------------------------------------- message requests

// requests watches what Meta sends of a message request, and what reaches the backend, before and after it is accepted.
func (p *run) requests(ctx context.Context) error {
	for i := 1; i <= 2; i++ {
		if err := p.messageRequest(ctx, i); err != nil {
			return err
		}
	}
	return nil
}

func (p *run) messageRequest(ctx context.Context, i int) error {
	n := p.code()
	first := p.sights.count(n)
	a, err := p.choose(ctx, fmt.Sprintf("Message request %d of 2 (one encrypted, one not, if you have both). From an account that has never written with the tested account and is not its friend, send the tested account: %s. Do NOT open it on the tested account.%s", i, p.text(n), pressEnter), "", "skip")
	if err != nil || a == "skip" {
		return err
	}
	q := Request{Outcome: NotRun, Kind: "unknown", Delivered: NotAsked, SeenAs: []string{}, ThenAs: []string{}}
	defer func() { p.r.Requests = append(p.r.Requests, q) }()
	p.o.Console.Say("Watching it for " + p.o.HoldFor.String() + ".")
	p.until(ctx, p.o.HoldFor, func() bool { return false })
	// Asked before anything is accepted, and kept whatever happens then.
	known := func(until time.Time) {
		m := p.crm.mark(n)
		if m == nil {
			return
		}
		q.Kind, q.AsHistory = "encrypted", m.history
		if m.plain {
			q.Kind = "unencrypted"
		}
		p.crm.get(func(c *crm) { q.Before = c.people[digest(m.peerID)].Before(until) })
	}
	known(time.Now())
	if q.Delivered, err = p.answer(ctx, "On the account that sent it: does Messenger say Delivered under it? Look now, before it is accepted."); err != nil {
		return err
	}
	if _, err := p.choose(ctx, "Press Enter FIRST. Only then, on your phone, open Message requests and accept it. Do not answer it.", ""); err != nil {
		return err
	}
	accepted, seen := time.Now(), p.sights.count(n)
	known(accepted)
	q.SeenAs = append(q.SeenAs, p.sights.how(n, first)...)
	// What Facebook put into the inbox at once was no request, so it cannot show how one is held.
	q.Straight = slices.ContainsFunc(q.SeenAs, func(how string) bool {
		return slices.Contains([]string{"push_inbox", "push_archive", "page_inbox", "page_archive"}, how)
	})
	p.sights.get(func(s *sights) { q.Held = s.held })
	p.o.Console.Say("Accept it now.")
	q.Outcome, err = p.wait(ctx, func(c *crm) bool { return c.marks[n] != nil })
	if err == nil && q.Outcome == NotSeen {
		// Whether it needs a new connection to come: Facebook tells what was accepted in ways the connector may not read.
		p.o.Console.Say("Making a new connection, to see whether it comes with that.")
		closed := 0
		p.sights.get(func(s *sights) { closed = s.closed })
		if err = p.drop(ctx, closed); err == nil {
			q.Late = p.until(ctx, p.o.WaitFor, func() bool { return p.crm.mark(n) != nil })
		}
	}
	known(accepted)
	if m := p.crm.mark(n); m != nil && !q.Before {
		q.Seconds = int(m.at.Sub(accepted).Seconds() + 0.5)
	}
	q.ThenAs = append(q.ThenAs, p.sights.how(n, seen)...)
	return err
}

// ---------------------------------------------------------------- what the other account sees

const closeTested = "close Messenger and Facebook everywhere on the tested account: swipe the apps away, close browser tabs."

// watch asks what the owner saw on his other account since the tested account was closed everywhere, and then makes the
// control without which a "no" counts for nothing: a text that comes live, so the connector was connected, and the phone
// opened, with somebody typing, seen by the other account.
//
// since is which connections there were when he began to watch, both of them up (connected says so): a text that comes
// after one was closed, lost or opened shows nothing of the time before.
func (p *run) watch(ctx context.Context, when string, kinds []int, since link, connected bool) error {
	w := Watch{When: when, Closed: NotAsked, Seen: NotAsked, Typing: NotAsked, Active: NotAsked, SawActive: NotAsked, SawSeen: NotAsked, SawTyping: NotAsked}
	ask := func(to *Answer, text string) (err error) {
		*to, err = p.answer(ctx, text)
		return
	}
	p.r.Owner.Watched = append(p.r.Owner.Watched, w)
	at := len(p.r.Owner.Watched) - 1
	defer func() { p.r.Owner.Watched[at] = w }()
	for _, q := range []struct {
		to   *Answer
		text string
	}{
		{&w.Closed, "Until now, were Messenger and Facebook closed on every device of the tested account?"},
		{&w.Seen, "On your other account: did a Seen mark (the tested account's small picture) appear under what you sent?"},
		{&w.Typing, "Did the typing dots appear?"},
		{&w.Active, "Was the tested account shown as active (a green dot, or Active now)?"},
	} {
		if err := ask(q.to, q.text); err != nil {
			return err
		}
	}
	for _, k := range kinds {
		n, o, err := p.await(ctx, k, other, ". (It shows that the connector was connected all the time.)")
		if err != nil {
			return err
		}
		m := p.crm.mark(n)
		live := o == Seen && m != nil && !m.history
		now, up, _, _ := p.sights.link()
		w.Live = w.Live || live && connected && up && now == since
		if when == "after_the_restarts" {
			p.r.Later[k] = map[bool]Outcome{true: Seen, false: NotSeen}[live]
		}
	}
	a, err := p.choose(ctx, "Now see that your other account can show all that: on your phone open Messenger and the chat you just wrote in, read it, type a few letters and leave them there for half a minute. Do not send them. Look at your other account meanwhile, then press Enter. (skip + Enter to leave it out: then nothing was observed)", "", "skip")
	if err != nil || a == "skip" {
		return err
	}
	for _, q := range []struct {
		to   *Answer
		text string
	}{
		{&w.SawActive, "With the phone open: did your other account show the tested account as active?"},
		{&w.SawSeen, "With the phone open: did the Seen mark appear under your last text?"},
		{&w.SawTyping, "With the phone open: did your other account show that it was typing?"},
	} {
		if err := ask(q.to, q.text); err != nil {
			return err
		}
	}
	return nil
}

// look measures the connector at rest while the owner watches the tested account from the other one.
func (p *run) look(ctx context.Context) error {
	if _, err := p.choose(ctx, "Next: what your other account sees. Turn on Active Status (Show when you're active) on BOTH accounts. Then "+closeTested+" Leave them closed until you are told. Press Enter when that is done.", ""); err != nil {
		return err
	}
	sent := false
	for _, k := range p.kinds() {
		_, o, err := p.await(ctx, k, other, ". Leave that chat open on your other account.")
		if err != nil {
			return err
		}
		sent = sent || o == Seen
		if o == NotSeen && k == 0 {
			// Two more hours would show nothing: the connector does not get what is sent.
			if a, err := p.choose(ctx, "The first text did not come, so most of what follows will not either. (stop + Enter to end here, go on + Enter to go on)", "stop", "go on"); err != nil {
				return err
			} else if a == "stop" {
				return errOwner
			}
		}
	}
	since, up, _, _ := p.sights.link()
	p.o.Console.Say("Measuring the connector at rest for " + p.o.IdleFor.String() + ". Send nothing. Keep the chat open on your other account and watch it: a Seen mark, typing, shown as active.")
	p.r.Idle = p.measure(ctx, p.o.IdleFor, func() bool { return false })
	if err := p.ended(ctx); err != nil || !sent {
		return err
	}
	return p.watch(ctx, "at_rest", p.kinds()[:1], since, up)
}

// ---------------------------------------------------------------- texts and voice messages

func (p *run) voices(ctx context.Context) error {
	if p.peers == [2]string{} {
		p.o.Console.Say("Without a chat that was tried, a voice message could be anybody's. It is left out.")
		return nil
	}
	for _, v := range []struct {
		text string
		to   *Voice
		from func(c *crm) Voice
	}{
		{other + ", send the tested account a voice message (hold the microphone), in the chat under test you used before.", &p.r.VoiceIn, func(c *crm) Voice { return c.in }},
		{phone + ", send your other account a voice message, in the same chat.", &p.r.VoiceOut, func(c *crm) Voice { return c.out }},
	} {
		p.crm.wantContent()
		o, err := p.action(ctx, v.text, func(c *crm) bool { return v.from(c).Outcome == Seen })
		p.crm.get(func(c *crm) { *v.to = v.from(c) })
		v.to.Outcome = o
		if err != nil {
			return err
		}
	}
	return nil
}

// sendHere sends the test text to the person who wrote a test text, and to nobody who is not under test.
func (p *run) sendHere(ctx context.Context, n int) (state, pending string, err error) {
	m := p.crm.mark(n)
	if m == nil || !slices.Contains(p.peers[:], m.peerID) {
		return "", "", nil
	}
	ans, err := p.call(ctx, http.MethodPost, "/messages", map[string]string{"clientId": newID(), "peerId": m.peerID, "body": p.message()})
	if err != nil {
		return "", "", err
	}
	state, _ = ans["state"].(string)
	pending, _ = ans["pendingId"].(string)
	return word(state), pending, nil
}

func (p *run) send(ctx context.Context) error {
	if _, err := p.choose(ctx, "Again "+closeTested+" Press Enter when that is done.", ""); err != nil {
		return err
	}
	since, up, _, _ := p.sights.link()
	type sent struct {
		Send
		k       int
		pending string
	}
	var list []sent
	for _, k := range p.kinds() {
		n, o, err := p.await(ctx, k, other, ". Leave that chat open on your other account.")
		if err != nil {
			return err
		}
		if o != Seen {
			continue
		}
		a, err := p.choose(ctx, "Press Enter to answer it from here with: "+p.message()+" (skip + Enter to leave it out)", "", "skip")
		if err != nil {
			return err
		} else if a == "skip" {
			continue
		}
		state, pending, err := p.sendHere(ctx, n)
		if err != nil {
			return err
		}
		s := sent{Send{State: state, Plain: k == 1, Arrived: NotRun, Mapped: NotRun}, k, pending}
		p.r.Sends = append(p.r.Sends, s.Send)
		came, err := p.answer(ctx, "Did it arrive on your other account?")
		if err != nil {
			return err
		}
		switch came {
		case Yes:
			s.Arrived = Seen
		case No:
			s.Arrived = NotSeen
		}
		p.r.Sends[len(p.r.Sends)-1] = s.Send
		list = append(list, s)
	}
	if len(list) == 0 {
		return nil
	}
	if err := p.watch(ctx, "after_the_sends", p.kinds()[:1], since, up); err != nil {
		return err
	}
	for i, s := range list {
		if s.State != "accepted" {
			continue
		}
		id, first, final := digest(s.pending), digest(messageID(s.pending)), true
		mapped, err := p.action(ctx, "You can open Messenger on your phone. "+phone+", unsend for everyone the message that was sent from here "+chatWords[s.k]+".", func(c *crm) bool {
			to, replaced := c.finals[id]
			final = !replaced
			return c.gone[first] || replaced && c.gone[to]
		})
		if err != nil {
			return err
		}
		p.r.Sends[i].Mapped, p.r.Sends[i].Final = mapped, final
	}
	return nil
}

// ---------------------------------------------------------------- edits, unsends, deletes

func (p *run) changes(ctx context.Context) error {
	for _, k := range p.kinds() {
		n, o, err := p.await(ctx, k, other, ".")
		if err != nil {
			return err
		}
		if o == Seen {
			p.r.Edit[k].Reached, p.r.Unsend[k].Reached = true, true
			to := p.code()
			if p.r.Edit[k].Outcome, err = p.action(ctx, fmt.Sprintf("%s, edit %s so that it reads: %s.", other, p.text(n), p.text(to)), func(c *crm) bool { return c.marks[n].editedTo == to }); err != nil {
				return err
			}
			if p.r.Unsend[k].Outcome, err = p.action(ctx, other+", unsend that message for everyone.", func(c *crm) bool { return c.gone[c.marks[n].id] }); err != nil {
				return err
			}
			p.unsent[k].in = n
		} else {
			p.r.Edit[k].Outcome, p.r.Unsend[k].Outcome = o, o
		}
		if n, o, err = p.await(ctx, k, phone, "."); err != nil {
			return err
		}
		p.r.UnsendSent[k] = Change{o, o == Seen}
		if o == Seen {
			if p.r.UnsendSent[k].Outcome, err = p.action(ctx, phone+", unsend that message for everyone.", func(c *crm) bool { return c.gone[c.marks[n].id] }); err != nil {
				return err
			}
			p.unsent[k].out = n
		}
		if err := p.deleteForYou(ctx, k); err != nil {
			return err
		}
	}
	// Disappearing messages and view-once photos exist in encrypted chats.
	if p.peers[0] == "" {
		return nil
	}
	var err error
	if p.r.OnceOpen, err = p.answer(ctx, "The end-to-end encrypted chat you use here: was it once not end-to-end encrypted (older messages in it from before)?"); err != nil {
		return err
	}
	n := p.code()
	o, err := p.action(ctx, fmt.Sprintf("Turn on disappearing messages in the end-to-end encrypted chat, send this text there from your other account: %s, and turn them off again.", p.text(n)), func(c *crm) bool {
		return c.marks[n] != nil && c.marks[n].peerID == p.peers[0] && !c.marks[n].plain && !c.marks[n].out
	})
	if err != nil {
		return err
	}
	p.r.Disappearing = Change{o, o == Seen}
	if m := p.crm.mark(n); m != nil {
		if m.expiresAt <= m.sentAt {
			p.r.Disappearing.Outcome = NotSeen // it came as a message that stays
		} else {
			p.r.ExpiryHours = int(time.Duration(m.expiresAt-m.sentAt) * time.Millisecond / time.Hour)
		}
	}
	p.crm.wantContent()
	once, live := 0, 0
	p.crm.get(func(c *crm) { once, live = c.once, c.n.LiveItems })
	o, err = p.action(ctx, other+", send a photo that can be viewed once, in the same chat.", func(c *crm) bool { return c.once > once })
	if err != nil {
		return err
	}
	p.r.ViewOnce.Outcome = o
	p.crm.get(func(c *crm) { p.r.ViewOnce.Reached = c.n.LiveItems > live })
	return nil
}

// deleteForYou deletes one received and one sent message for the tested account only, and waits to see whether that
// reaches the connector. A message sent after it shows that the connection was alive meanwhile.
func (p *run) deleteForYou(ctx context.Context, k int) error {
	d := &p.r.DeleteForYou[k]
	in, o, err := p.await(ctx, k, other, ".")
	if err != nil || o != Seen {
		d.Received = o
		return err
	}
	out, o, err := p.await(ctx, k, phone, ".")
	if err != nil {
		return err
	}
	text := p.text(in)
	sent := o == Seen
	if sent {
		text += " and " + p.text(out)
	} else {
		d.Sent = o
	}
	open, _, _, _ := p.sights.link()
	a, err := p.choose(ctx, fmt.Sprintf("%s, delete %s FOR YOU only. Do not unsend for everyone.%s", phone, text, pressEnter), "", "skip")
	if err != nil {
		return err
	}
	if a == "skip" {
		d.Received, d.Sent = Skipped, Skipped
		return nil
	}
	p.deleted[k] = forYou{in: in}
	if sent {
		p.deleted[k].out = out
	}
	// Facebook tells of a deletion on the connection that was open when it was made. What comes on it afterwards shows that
	// the deletion would have come too.
	_, _, lives, secrets := p.sights.link()
	p.until(ctx, p.o.WatchFor, func() bool { return p.crm.unsent(in) && (!sent || p.crm.unsent(out)) })
	_, o, err = p.await(ctx, k, other, ".")
	if err != nil {
		return err
	}
	after := func() {
		l, _, newLives, newSecrets := p.sights.link()
		d.Pushed = d.Pushed || l == open && newLives > lives
		d.Secret = d.Secret || l == open && newSecrets > secrets
	}
	if after(); !d.Pushed && k == 0 && p.peers[1] != "" {
		if _, _, err = p.await(ctx, 1, other, ". (It shows that the other connection is alive.)"); err != nil {
			return err
		}
		after()
	}
	if !d.Pushed {
		if err := p.bump(ctx, func() bool { after(); return d.Pushed }); err != nil {
			return err
		}
	}
	d.Control = o
	seen := func(n int) Outcome {
		if p.crm.unsent(n) {
			return Seen
		}
		return NotSeen
	}
	d.Received = seen(in)
	if sent {
		d.Sent = seen(out)
	}
	return p.ended(ctx)
}

// bump has the owner make something that Facebook pushes on the unencrypted connection, without a text: with no
// unencrypted chat nothing else does.
func (p *run) bump(ctx context.Context, came func() bool) error {
	a, err := p.choose(ctx, "On your phone, archive or mute one of the chats under test, never another chat, or undo that. (It shows that the unencrypted connection is alive.)"+pressEnter, "", "skip")
	if err != nil || a == "skip" {
		return err
	}
	p.until(ctx, p.o.WaitFor, came)
	return p.ended(ctx)
}

// ---------------------------------------------------------------- the same id, pushed and in the backup

// ids reads the backup again for the chats that had live messages, so that what was pushed is looked for there.
func (p *run) ids(ctx context.Context) error {
	if !p.r.PINAccepted {
		p.o.Console.Say("Without the PIN the backup cannot be compared.")
		return nil
	}
	in, o, err := p.await(ctx, 0, other, ".")
	if err != nil || o != Seen {
		return err
	}
	out, o, err := p.await(ctx, 0, phone, ".")
	if err != nil || o != Seen {
		return err
	}
	a, err := p.choose(ctx, "Press Enter to send one more text from here to that chat, to see whether it comes into the backup. It stays. (skip + Enter to leave it out)", "", "skip")
	if err != nil {
		return err
	}
	here := ""
	if a != "skip" {
		state, pending, err := p.sendHere(ctx, in)
		if err != nil {
			return err
		}
		if state == "accepted" {
			here, p.r.SameIDs.SentFromHere = newObserver(nil, p.key, p.texts).hash(pending), NotSeen
		}
	}
	for p.r.SameIDs.Rereads < 3 {
		if _, err := p.choose(ctx, "Keep Messenger open on your phone for one minute, so that it writes its backup. Then press Enter. The connector is stopped once and reads the backup of these chats again.", ""); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p.dir, rereadFile), nil, 0o600); err != nil {
			return err
		}
		p.stop(syscall.SIGTERM)
		if err := p.spawn(ctx); err != nil {
			return err
		}
		if err := p.mustBeBack(ctx); err != nil {
			return err
		}
		p.r.SameIDs.Rereads++
		p.until(ctx, p.o.WaitFor, func() bool {
			var done bool
			p.sights.get(func(s *sights) {
				found := map[int]bool{}
				for _, b := range s.backup {
					found[b.Code] = true
					if here != "" && b.R == here {
						p.r.SameIDs.SentFromHere = Seen
					}
				}
				done = found[in] && found[out] && p.r.SameIDs.SentFromHere != NotSeen
			})
			return done
		})
		if err := p.ended(ctx); err != nil {
			return err
		}
		if s := p.sights.same(); s.Received+s.ReceivedDiffers > 0 && s.Sent+s.SentDiffers > 0 {
			break
		}
		p.o.Console.Say("The backup does not have them yet.")
	}
	p.o.Console.Say("The backup was read.")
	return nil
}

// ---------------------------------------------------------------- refusals

// drop makes the child close its connection and open a new one in the same process, and waits until it was closed.
func (p *run) drop(ctx context.Context, closed int) error {
	if err := p.ended(ctx); err != nil {
		return err
	}
	if _, err := p.request(ctx, http.MethodPost, reconnectPath, nil); err != nil {
		return err
	}
	p.until(ctx, p.o.Reconnect+p.o.WaitFor, func() bool {
		var yes bool
		p.sights.get(func(s *sights) { yes = s.closed > closed })
		return yes
	})
	return p.ended(ctx)
}

// refusals shows what Meta does with a message that was not acknowledged: the
// vault refuses it, so the connector leaves it with Meta. Then the vault takes
// commits again: in the same process, or in the one after a SIGKILL. An
// encrypted message must come again on an encrypted connection that was opened
// after the refusal. In the same process the connector keeps trying to commit
// an unencrypted message it was pushed, so there the whole connection is
// dropped first. Every new connection loads the inbox page with the last
// messages of each chat, confirmed or not: whether Meta sent an unencrypted one
// again or that load brought it is told by what else of the chat came with it.
func (p *run) refusals(ctx context.Context) error {
	refuse := filepath.Join(p.dir, refuseFile)
	if err := p.needChats(ctx, p.kinds()); err != nil {
		return err
	}
	for _, kill := range []bool{false, true} {
		to := [2]*Resend{&p.r.RefusedEncrypted, &p.r.RefusedPlain}
		if kill {
			to = [2]*Resend{&p.r.KilledEncrypted, &p.r.KilledPlain}
		}
		for _, k := range p.kinds() {
			if p.peers[k] == "" {
				continue
			}
			if err := p.refusal(ctx, refuse, k, kill, to[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

// needChats tries the kinds of chat that were not tried yet: without one, a text could be anybody's.
func (p *run) needChats(ctx context.Context, kinds []int) error {
	for _, k := range kinds {
		if p.peers[k] == "" {
			p.o.Console.Say("No chat was tried " + chatWords[k] + ", so one is tried now.")
			if _, _, err := p.await(ctx, k, other, "."); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *run) refusal(ctx context.Context, refuse string, k int, kill bool, to *Resend) error {
	n := p.code()
	var hidden, taken, closed, bad int
	p.sights.get(func(s *sights) { hidden, taken, closed = s.refused[0], s.taken[n], s.closed })
	p.crm.get(func(c *crm) { bad = c.n.Undecryptable })
	asked := p.sights.now()
	if err := os.WriteFile(refuse, nil, 0o600); err != nil {
		return reason("folder")
	}
	defer func() { _ = os.Remove(refuse) }()
	// While it refuses, the connector opens a new encrypted connection every 30 seconds. The owner may be away.
	var late atomic.Bool
	ending := time.AfterFunc(p.o.RefuseMax, func() {
		late.Store(true)
		_ = os.Remove(refuse)
	})
	defer ending.Stop()
	a, err := p.choose(ctx, fmt.Sprintf("The connector now takes nothing. %s, send this text %s: %s.%s", other, chatWords[k], p.text(n), pressEnter), "", "skip")
	if err != nil {
		return err
	}
	if !ending.Stop() || late.Load() {
		p.o.Console.Say("That took longer than " + p.o.RefuseMax.String() + ", so the connector takes messages again. This one is left out.")
		to.Outcome, to.Late = Skipped, true
		return nil
	}
	if a == "skip" {
		to.Outcome = Skipped
		return nil
	}
	// Long enough for it to have come, and to have been refused.
	refusals := func() (c int) {
		// An encrypted text is refused with its session, where it may not be readable: then any refused message counts.
		p.sights.get(func(s *sights) { c = s.refused[n] + s.refused[0] - hidden })
		return
	}
	p.o.Console.Say("Waiting for it to come and be refused.")
	p.until(ctx, p.o.RefuseFor, func() bool { return refusals() > 0 })
	at := p.sights.now() // a connection that counts is opened after this
	p.until(ctx, p.o.RefuseFor/4, func() bool { return false })
	to.Early = p.crm.mark(n) != nil
	if err := p.ended(ctx); err != nil {
		return err
	}
	switch {
	case kill:
		p.stop(syscall.SIGKILL)
	case k == 1:
		if err := p.drop(ctx, closed); err != nil {
			return err
		}
	}
	p.sights.get(func(s *sights) { to.Unread = s.refused[0] - hidden })
	to.Refused = refusals()
	// Dropping the connection ended the refusal already, so that the next connection is not refused too.
	if err := os.Remove(refuse); err != nil && !errors.Is(err, os.ErrNotExist) {
		return reason("folder")
	}
	start := time.Now()
	if kill {
		if err := p.spawn(ctx); err != nil {
			return err
		}
		if err := p.mustBeBack(ctx); err != nil {
			return err
		}
	}
	// Live, or with the inbox page. A copy that the backup gives is not waited for, and not taken for it.
	p.until(ctx, p.o.WaitFor, func() bool {
		paged := false
		p.sights.get(func(s *sights) { paged = slices.ContainsFunc(s.codes[n], func(x sight) bool { return x.K == "page" }) })
		m := p.crm.mark(n)
		return m != nil && (m.live || paged)
	})
	if err := p.ended(ctx); err != nil {
		return err
	}
	ok := p.crm.mark(n) != nil
	to.Outcome, to.Seconds = NotSeen, 0
	if ok {
		to.Outcome, to.Seconds = Seen, int(time.Since(start).Seconds()+0.5)
		p.o.Console.Say("It came.")
		p.until(ctx, p.o.RefuseFor/4, func() bool { return false })
		m := p.crm.mark(n)
		to.Times, to.Again = m.times, m.live
		p.sights.get(func(s *sights) {
			to.Taken = s.taken[n] - taken
			// Of an unencrypted chat: what Facebook sends at a connect can come as history. What comes as history without
			// it is the backup's copy.
			to.Again = to.Again || k == 1 && slices.ContainsFunc(s.codes[n], func(x sight) bool { return x.K == "page" })
		})
		if k == 0 {
			to.NewConn = p.sights.again(n, at)
		} else {
			to.Way = p.sights.wayBack(n, at)
			to.NewConn = to.Way != ""
		}
		p.crm.get(func(c *crm) { to.Bad = max(c.n.Undecryptable-bad, p.sights.now().bad-asked.bad) })
		if p.wrongChat(n, k) || m.out || m.peerID != p.peers[k] {
			p.o.Console.Say("That was not sent as asked, so it is left out.")
			*to = Resend{Outcome: Skipped}
		}
	} else {
		if k == 1 && !to.Early {
			to.Way = missing
		}
		p.o.Console.Say("It did not come.")
	}
	return p.ended(ctx)
}

// ---------------------------------------------------------------- a stretch longer than one load

// stretch has numbered texts sent in one unencrypted chat while the connector is off, more of them when the inbox load
// brought them all, so that some have to be fetched for the gap.
func (p *run) stretch(ctx context.Context) error {
	if p.r.HasPlain == No {
		return nil
	}
	if err := p.needChats(ctx, []int{1}); err != nil || p.peers[1] == "" {
		return err
	}
	next := stretchBase + 1
	for _, wanted := range stretches {
		size := wanted + spare
		st := Stretch{Outcome: NotRun, Sent: size}
		from, to := next, next+size-1
		next = to + 1
		p.stop(syscall.SIGTERM)
		if err := p.ended(ctx); err != nil {
			return err
		}
		for n := from; n <= to; n++ {
			p.crm.expect(n)
		}
		a, err := p.choose(ctx, fmt.Sprintf("The connector is off now. %s, send %d texts %s, each with a number of its own, going up by one: %s, %s, and so on to %s.%s", other, size, chatWords[1], p.text(from), p.text(from+1), p.text(to), pressEnter), "", "skip")
		if err != nil {
			return err
		}
		off := time.Now()
		if err := p.spawn(ctx); err != nil {
			return err
		}
		if err := p.mustBeBack(ctx); err != nil {
			return err
		}
		if a == "skip" {
			st.Outcome = Skipped
			p.r.Stretches = append(p.r.Stretches, st)
			return nil
		}
		came := func(c *crm, n int) bool {
			m := c.marks[n]
			return m != nil && m.plain && !m.out && m.peerID == p.peers[1]
		}
		count := func(c *crm) (got, late int) {
			for n := from; n <= to; n++ {
				if came(c, n) {
					got++
					if time.UnixMilli(c.marks[n].sentAt).After(off) {
						late++
					}
				}
			}
			return
		}
		st.Outcome, err = p.wait(ctx, func(c *crm) bool { got, _ := count(c); return got == size })
		if err != nil {
			return err
		}
		if st.Outcome == NotSeen {
			var gone []int
			p.crm.get(func(c *crm) {
				for n := from; n <= to; n++ {
					if !came(c, n) {
						gone = append(gone, n)
					}
				}
			})
			never, err := p.neverSent(ctx, 1, gone, 0)
			if err != nil {
				return err
			}
			st.NeverSent, st.Sent = never, size-never
		}
		p.crm.get(func(c *crm) {
			st.Arrived, st.Late = count(c)
			st.ByLoad, st.ByPush, st.ByGap = p.sights.ways(from, to, func(n int) bool { return came(c, n) })
		})
		p.r.Stretches = append(p.r.Stretches, st)
		p.o.Console.Say(fmt.Sprintf("%d of %d came: %d with the inbox page, %d with what Facebook pushed, %d fetched for the gap.", st.Arrived, st.Sent, st.ByLoad, st.ByPush, st.ByGap))
		if st.Arrived < st.Sent || st.Sent < wanted || st.ByGap > 0 || st.Late > 0 {
			return nil
		}
	}
	return nil
}

// ---------------------------------------------------------------- reading on

// reading asks Facebook for a page of the archive and for a further page of the inbox, whether or not anything needs it.
func (p *run) reading(ctx context.Context) error {
	a, err := p.choose(ctx, "Next, Facebook is asked for a page of the archive and for a further page of the inbox. On your phone, archive one of the chats under test, never another chat: Facebook tells where its archive is only with a chat in it. Then press Enter. (skip + Enter to leave the two out)", "", "skip")
	if err != nil {
		return err
	}
	if p.r.ReadOn = Skipped; a == "skip" {
		return nil
	}
	p.r.ReadOn = Seen
	if p.r.Archived, err = p.answer(ctx, "Is there now an archived chat on the tested account?"); err != nil {
		return err
	}
	ask := func(folder provider.Folder) (out provider.Reading, err error) {
		ans, err := p.request(ctx, http.MethodPost, readPath+"?folder="+string(folder), nil)
		if err == nil {
			raw, _ := json.Marshal(ans)
			_ = json.Unmarshal(raw, &out)
			err = p.ended(ctx)
		}
		// One request a second, as the connector will read.
		p.until(ctx, min(time.Second, p.o.WaitFor), func() bool { return false })
		return
	}
	// The inbox first: nothing that comes with the archive is taken for a range of it.
	failed := func(r provider.Reading) bool { return r.Failed || r.Asked && !r.Answered }
	for range 2 {
		if p.r.InboxPage, err = ask(provider.FolderInbox); err != nil {
			return err
		}
		if !p.r.InboxPage.First || !p.r.InboxPage.Range {
			break
		}
		// No range was known, so the first page was asked for. With its range the further one can be.
	}
	if failed(p.r.InboxPage) {
		p.o.Console.Say("Facebook did not answer that. Nothing more is asked for.")
		return nil
	}
	// The archive's place may come a while after the chat was archived. Until it is known nothing is sent.
	for end := time.Now().Add(p.o.WatchFor); ; {
		if p.r.Archive, err = ask(provider.FolderArchive); err != nil {
			return err
		}
		if !p.r.Archive.NoPlace || time.Now().After(end) {
			return nil
		}
	}
}

// ---------------------------------------------------------------- restores

type span struct{ from, to time.Time }

// reconnected waits for the connection after a start. It answers whether all three things of criterion 27, b, came from
// Facebook: the same account in the inbox page, messagix's ConnectedEvent and whatsmeow's events.Connected.
func (p *run) reconnected(ctx context.Context) (bool, error) {
	ok := p.back(ctx)
	if err := p.ended(ctx); err != nil {
		return false, err
	}
	inbox := ""
	p.sights.get(func(s *sights) { inbox = s.inbox })
	if inbox != "" && inbox != newObserver(nil, p.key, p.texts).hash(p.account) {
		p.r.OtherUser++
		ok = false
	}
	return ok, nil
}

// mustBeBack ends the run when the connector is not connected again after a start that is none of the counted ones.
func (p *run) mustBeBack(ctx context.Context) error {
	ok, err := p.reconnected(ctx)
	if err != nil || ok {
		return err
	}
	p.o.Console.Say("It did not connect again. The proof stops here.")
	return p.giveUp()
}

// restores kills the child at random moments, and once ends it politely, and
// counts what comes back: the same user, with no sign-in, both connections up,
// reading everything. Then it stops it a few seconds after a start, after a
// while off: what was sent meanwhile comes in the answers to messagix's own
// sync requests, which messagix acknowledges before the connector sees them.
func (p *run) restores(ctx context.Context) error {
	if err := p.needChats(ctx, p.kinds()); err != nil {
		return err
	}
	first := p.text(restartBase + 1)
	if len(p.kinds()) == 2 {
		first += " in the end-to-end encrypted chat, and " + p.text(2*restartBase+1) + " in the other"
	}
	whole := (time.Duration(p.o.Restores+1+p.o.SyncStops)*((p.o.GapMin+p.o.GapMax)/2+20*time.Second) + time.Duration(p.o.SyncStops)*p.o.DownFor).Round(time.Minute)
	bad, items := 0, 0
	p.crm.get(func(c *crm) { bad, items = c.n.Undecryptable, c.n.LiveItems })
	if _, err := p.choose(ctx, fmt.Sprintf("Next the connector is stopped and started %d times, about %s. From your other account, keep sending texts with numbers that go up by one, each in a message of its own, about one every 20 seconds in each chat. Start with %s. Use the chats you used before, and remember the last number of each. First "+closeTested+" Press Enter to begin.",
		p.o.Restores+1+2*p.o.SyncStops, whole, first), ""); err != nil {
		return err
	}
	// What a start came to is counted only once it is known: a run that ends in between has shown nothing of it. Starts
	// that did not connect count when a later one did; when none did, it may be this Mac's network, and the run ends.
	const kill, term, sync = 0, 1, 2
	done, connected := [3]*int{&p.r.Kills, &p.r.Terms, &p.r.SyncStops}, [3]*int{&p.r.KillsConnected, &p.r.TermsConnected, &p.r.SyncConnected}
	failed, half := []int{}, 0
	again := func(what int) (counted bool, err error) {
		ok, err := p.reconnected(ctx)
		if err != nil {
			return false, err
		}
		here, other, answered := 0, p.r.OtherUser, false
		p.sights.get(func(s *sights) { here, answered = s.here, s.inbox != "" || s.connected || s.e2ee })
		if ok && here > 0 {
			// The connector made another connection after the start. That is no restart that connected, and no failed one.
			p.r.NotCounted++
			if p.o.Console.Say("It had to connect a second time, so this restart is not counted. Keep sending."); p.r.NotCounted > mostReconnects {
				return false, p.giveUp()
			}
			return false, nil
		}
		if !ok && !answered && other == 0 && p.r.NewSignIns == 0 {
			if failed = append(failed, what); len(failed) == 3 {
				p.o.Console.Say("It did not connect three times in a row. The proof stops here. That need not be Facebook: look at this Mac's network.")
				return false, p.giveUp()
			}
			return true, nil
		}
		for _, w := range failed {
			*done[w]++
		}
		failed = nil
		*done[what]++
		if ok {
			*connected[what]++
			half = 0
		} else if half++; half == 3 {
			p.o.Console.Say("It did not connect three times in a row. The proof stops here.")
			return false, p.giveUp()
		}
		return true, nil
	}
	pause := func(d time.Duration) error {
		end := time.Now().Add(d)
		p.until(ctx, d, func() bool { return !time.Now().Before(end) })
		return p.ended(ctx)
	}
	// window waits a random while, and then until a number came in each kind of chat: a stop with nothing on the way shows little.
	p.lastStop = time.Now()
	window := func() error {
		from, stop := time.Now(), p.lastStop
		if err := pause(between(p.o.GapMin, p.o.GapMax)); err != nil {
			return err
		}
		covered := func(k int) (yes bool) {
			p.crm.get(func(c *crm) { yes = c.since(k, stop, from) })
			return
		}
		all := func() bool { return !slices.ContainsFunc(p.kinds(), func(k int) bool { return !covered(k) }) }
		if !all() {
			p.o.Console.Say("Waiting for a number in each chat. Keep sending.")
			p.until(ctx, p.o.WaitFor, all)
		}
		for _, k := range p.kinds() {
			if !covered(k) {
				p.r.EmptyWindows[k]++
			}
		}
		return p.ended(ctx)
	}
	for i := 0; i <= p.o.Restores; {
		if err := window(); err != nil {
			return err
		}
		what := kill
		if i == p.o.Restores {
			what = term
			if !p.stop(syscall.SIGTERM) {
				if err := p.ended(ctx); err != nil {
					return err
				}
				p.r.TermForced++
			}
		} else {
			p.stop(syscall.SIGKILL)
		}
		if err := p.spawn(ctx); err != nil {
			return err
		}
		counted, err := again(what)
		if err != nil {
			return err
		}
		if counted {
			i++
			p.o.Console.Say(fmt.Sprintf("Restart %d of %d: connected again: %v. Keep sending.", i, p.o.Restores+1, len(failed) == 0))
		}
	}
	var down []span
	for i := 0; i < p.o.SyncStops; {
		if err := window(); err != nil {
			return err
		}
		p.stop(syscall.SIGKILL)
		off := span{from: time.Now()}
		p.o.Console.Say("Off for " + p.o.DownFor.String() + ". Send two numbers in each chat now.")
		if err := pause(p.o.DownFor); err != nil {
			return err
		}
		off.to = time.Now()
		if err := p.spawn(ctx); err != nil {
			return err
		}
		if err := pause(between(0, p.o.SyncAfter)); err != nil {
			return err
		}
		p.stop(syscall.SIGKILL)
		if err := p.spawn(ctx); err != nil {
			return err
		}
		counted, err := again(sync)
		if err != nil {
			return err
		}
		if counted {
			i++
			down = append(down, off)
			p.o.Console.Say(fmt.Sprintf("Stop during the sync %d of %d: connected again: %v. Keep sending.", i, p.o.SyncStops, len(failed) == 0))
		}
	}
	// No later start connected: these failed, and the run did not.
	for _, w := range failed {
		*done[w]++
	}
	p.o.Console.Say("Done. Stop sending.")
	last := [2]int{}
	for _, k := range p.kinds() {
		n, err := p.lastNumber(ctx, k)
		if err != nil {
			return err
		}
		last[k] = n
	}
	// What was sent during the last restart still has to arrive.
	p.until(ctx, p.o.WaitFor, func() bool {
		all := true
		p.crm.get(func(c *crm) {
			for k, n := range last {
				got, _, _ := c.arrived(k, n)
				all = all && got == n
			}
		})
		return all
	})
	for _, k := range p.kinds() {
		var gone []int
		p.crm.get(func(c *crm) { gone = c.gaps(k, last[k]) })
		never, err := p.neverSent(ctx, k, gone, (k+1)*restartBase)
		if err != nil {
			return err
		}
		p.r.NeverSent[k] = never
	}
	p.crm.get(func(c *crm) {
		p.r.RestoreMessages, p.r.RestoreBad, p.r.RestoreOdd = c.n.LiveItems-items, c.n.Undecryptable-bad, c.odd
		p.r.RestoreSentEncrypted, p.r.RestoreSentPlain = last[0]-p.r.NeverSent[0], last[1]-p.r.NeverSent[1]
		for k, got := range []*int{&p.r.RestoreGotEncrypted, &p.r.RestoreGotPlain} {
			n, history, twice := c.arrived(k, last[k])
			*got = n
			p.r.RestoreAsHistory += history
			p.r.RestoreTwice += twice
		}
		for _, d := range down {
			for _, k := range p.kinds() {
				n := c.between(k, d.from, d.to)
				p.r.SyncWhileDown += n
				if n == 0 {
					p.r.SyncEmpty++
				}
			}
		}
	})
	return p.ended(ctx)
}

// lastNumber asks for the last number that was sent in a kind of chat, and again while it does not fit what came.
func (p *run) lastNumber(ctx context.Context, k int) (int, error) {
	base, typed := (k+1)*restartBase, -1
	question := "What is the number of the last text you sent " + chatWords[k] + "? (the number alone, " + strconv.Itoa(base) + " or 0 for none)"
	for {
		a, err := p.ask(ctx, question)
		if err != nil {
			return 0, err
		}
		high := 0
		p.crm.get(func(c *crm) { high = c.highest(k) })
		if strings.ToLower(a) == "slip" && high > 0 && typed >= 0 {
			// The higher one was a slip of the fingers, so it is none of the numbers in order.
			p.crm.get(func(c *crm) { c.slips[k][high] = true })
			p.r.Slips++
			p.crm.get(func(c *crm) { high = c.highest(k) })
			a = strconv.Itoa(base + typed)
		}
		n, err := strconv.Atoi(a)
		if err == nil && n == 0 {
			n = base
		}
		n -= base
		switch {
		case err != nil || n < 0 || n >= restartBase:
			p.o.Console.Say(fmt.Sprintf("That is none of the numbers of this kind of chat. They go from %d to %d.", base+1, base+restartBase-1))
		case n < high:
			typed = n
			question = fmt.Sprintf("%s came too, and is higher than that. Type the last number again, or slip + Enter if you mistyped that one and %d is the last in order:", p.text(base+high), base+n)
		case n > high && n != typed:
			typed = n
			question = fmt.Sprintf("That is higher than any that came (%d). Look at your other account, and type the last number again:", base+high)
		default:
			return n, nil
		}
	}
}

// mostAsked is how many missing numbers are asked about. More than that are no slips.
const mostAsked = 20

// neverSent asks of each missing number whether the other account's chat shows it as sent. What was never sent cannot arrive.
func (p *run) neverSent(ctx context.Context, k int, gone []int, base int) (n int, err error) {
	if len(gone) > mostAsked {
		p.o.Console.Say(fmt.Sprintf("%d numbers are missing %s. That is too many for slips, so they count as sent.", len(gone), chatWords[k]))
		return 0, nil
	}
	for _, x := range gone {
		hint := ""
		p.crm.get(func(c *crm) {
			if c.elsewhere[base+x] {
				hint = " It came in the other kind of chat."
			}
		})
		a, err := p.choose(ctx, fmt.Sprintf("%s did not come %s.%s Look in that chat on your other account: is it there, and shown as sent? (sent + Enter, or not sent + Enter when it is not in that chat)", p.text(base+x), chatWords[k], hint), "sent", "not sent")
		if err != nil {
			return n, err
		}
		if a == "not sent" {
			n++
		}
	}
	return n, nil
}

// closing is after the restarts: what the other account saw, and a text in each kind of chat, which shows that both
// connections are alive. What was deleted or unsent long before is judged after that.
func (p *run) closing(ctx context.Context) error {
	since, up, lives, _ := p.sights.link()
	if err := p.watch(ctx, "after_the_restarts", p.kinds(), since, up); err != nil {
		return err
	}
	pushed := func() bool {
		_, _, now, _ := p.sights.link()
		return now > lives
	}
	if !pushed() && p.r.HasPlain == No {
		// Without an unencrypted chat no message comes on that connection. Something else has to.
		if err := p.bump(ctx, pushed); err != nil {
			return err
		}
	}
	p.r.LaterPush = pushed()
	return nil
}

// giveUp ends the run as one that Facebook did not let connect.
func (p *run) giveUp() error {
	p.sights.add(sight{K: "stop", Row: connectFailed})
	return errConnect
}

// back waits until the restored session is connected again: Meta's inbox page named the account, and both connections,
// the unencrypted and the encrypted one, say that they are up. Nothing the vault or the connector itself says counts for
// it; the connector is only given the time to be ready, and asked whether it wants a sign-in.
func (p *run) back(ctx context.Context) (ok bool) {
	p.until(ctx, p.o.WaitFor, func() bool {
		s, err := p.call(ctx, http.MethodGet, "", nil)
		if err != nil {
			return false
		}
		state, _ := s["state"].(string)
		if strings.HasPrefix(state, "waiting_") || state == "signed_out" || state == "check_needed" || state == "blocked" {
			p.r.NewSignIns++
			p.sights.add(sight{K: "stop", Row: map[bool]string{true: "signed_out", false: state}[strings.HasPrefix(state, "waiting_")]})
			return true
		}
		ok = ok || p.up()
		return ok && state == string(signin.StateReady)
	})
	return
}

// up says whether Facebook's answers show that this process is connected.
func (p *run) up() (yes bool) {
	p.sights.get(func(s *sights) { yes = s.inbox != "" && s.connected && s.socket && s.e2ee })
	return
}

// settle waits for the connector's counts as they are after everything: without them "nothing waits" says nothing.
func (p *run) settle(ctx context.Context) error {
	p.o.Console.Say("Waiting for the connector's last counts. Send nothing.")
	before := 0
	p.crm.get(func(c *crm) { before = c.beats })
	p.until(ctx, 2*p.o.Heartbeat+p.o.WaitFor, func() bool {
		var yes bool
		// Two: the first may have been made before the last message was taken.
		p.crm.get(func(c *crm) { yes = c.beats >= before+2 })
		return yes
	})
	return p.ended(ctx)
}

// ---------------------------------------------------------------- after the sign-out

// after asks what only the owner sees, and signs in once more for the way to confirm that was not used. It is for a
// run that came to its end: after one that Facebook stopped nothing is asked and nothing is signed in.
func (p *run) after(ctx context.Context) error {
	p.over = true
	p.save()
	if !p.r.Connected || p.stopped() != "" || p.o.only != nil && !p.o.only["after"] {
		return ctx.Err()
	}
	where, err := p.choose(ctx, "On facebook.com, under Accounts Center, Password and security, Where you're logged in: is there a sign-in of today that is this connector's? Only look; it is removed at the end. (there, elsewhere or no: there when it is in that place, elsewhere when you found it in another one; write that place down beside the report)", "there", "elsewhere", "no")
	if err != nil {
		return err
	}
	p.r.Owner.Listed = map[string]string{"there": "where_ms69_says", "elsewhere": "elsewhere", "no": "not_found"}[where]
	if where != "no" {
		if p.r.Owner.ToldBy, err = p.choose(ctx, "What tells it from your own phone? Write down, beside the report, what it says there. (one word: name, device, place, time or nothing)", "name", "device", "place", "time", "nothing"); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(p.r.Owner.Watched, func(w Watch) bool { return w.Active == Yes }) {
		p.o.Console.Say("The connector is off. Waiting " + p.o.LingerFor.String() + ". Again, " + closeTested)
		p.until(ctx, p.o.LingerFor, func() bool { return false })
		if p.r.Owner.ActiveAfter, err = p.answer(ctx, "On your other account: is the tested account still shown as active now?"); err != nil {
			return err
		}
	}
	return p.second(ctx)
}

// second signs in once more, in a folder of its own, with the way to confirm that the first sign-in did not use.
func (p *run) second(ctx context.Context) error {
	way := ""
	switch {
	case !p.r.CodeUsed:
		way = "a security code"
	case (p.r.ApprovalOffered || !p.r.WaysShown && p.r.OtherWay) && !p.r.Approved:
		way = "approval on another device (choose approve; at a code, type another to see the ways)"
	default:
		return nil
	}
	a, err := p.ask(ctx, "One more sign-in, with "+way+": it connects, and ends at once. It is one more new sign-in for Facebook to look at. Type "+againWord+" and press Enter for it. Anything else leaves it out.")
	if err != nil {
		return err
	}
	if a != againWord {
		p.r.SecondSignIn = Skipped
		return nil
	}
	q := newRun(p.o, newReport())
	q.noPIN, q.expect = true, p.account
	err = q.whole(ctx, func(ctx context.Context, token string) error {
		if err := q.spawn(ctx); err != nil {
			return err
		}
		return q.signIn(ctx, token)
	})
	if q.dir == "" {
		p.r.SecondSignIn = NotRun // it never began
		return ctx.Err()
	}
	p.r.SignIns += q.r.SignIns
	p.r.SecondSignIn = NotSeen
	p.r.WaysShown, p.r.OtherWay, p.r.ApprovalOffered = p.r.WaysShown || q.r.WaysShown, p.r.OtherWay || q.r.OtherWay, p.r.ApprovalOffered || q.r.ApprovalOffered
	if q.r.Connected && err == nil {
		p.r.SecondSignIn = Seen
		p.r.CodeUsed, p.r.Approved = p.r.CodeUsed || q.r.CodeUsed, p.r.Approved || q.r.Approved
	}
	p.r.FolderDeleted = p.r.FolderDeleted && q.r.FolderDeleted
	p.r.SignOutAsked = p.r.SignOutAsked && (q.r.SignOutAsked || !q.r.Connected)
	if why := q.stopped(); why != "" {
		p.r.NeedsPerson = map[string]int{why: 1}
		if why == connectFailed {
			return errConnect
		}
		return errStopped
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errDied) {
		p.r.Deaths++
		return err
	}
	if err != nil {
		p.o.Console.Say("The second sign-in did not finish.")
	}
	return nil
}
