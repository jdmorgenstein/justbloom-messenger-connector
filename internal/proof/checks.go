package proof

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Verdict of one part of criterion 27.
type Verdict string

// Verdicts. NotObserved has not passed: it was skipped, not reached, or this run could not show it.
const (
	Pass        Verdict = "pass"
	Fail        Verdict = "fail"
	NotObserved Verdict = "not_observed"
)

// Check is one part of criterion 27 as this run showed it. Every sentence is a constant of this file.
type Check struct {
	Part      string   `json:"part"` // the letter of criterion 27, or run
	ID        string   `json:"id"`
	What      string   `json:"what"`
	Verdict   Verdict  `json:"verdict"`
	Why       string   `json:"why"`
	DependsOn []string `json:"dependsOn"`
	// Excepted: criterion 27 does not count this against the run (of some, with the owner's line in the ticket).
	Excepted bool `json:"excepted"`
	// Accepted: the owner may accept this fail in the ticket.
	Acceptable bool `json:"ownerMayAccept"`
}

// fixed puts a sentence on the report's list, so nothing else can be written there.
func fixed(s string) string { allowed[s] = true; return s }

// What a verdict rests on.
var (
	onMeta     = fixed("How Facebook behaved on this account, on this day, from this Mac's address.")
	onPhone    = fixed("The owner did the step on the tested account's phone as asked.")
	onNumbers  = fixed("The last numbers the owner typed, and that he sent every number up to them.")
	onEye      = fixed("What the owner saw on the second account.")
	onCommit   = fixed("The connector's own counts. They come with a heartbeat, after the last message.")
	onLibrary  = fixed("The log lines the pinned libraries write when they drop a message. One dropped without such a line is not counted.")
	onBackup   = fixed("That the tested account's phone had written its messages to the encrypted backup by then.")
	onPIN      = fixed("The PIN was entered and accepted.")
	onRequest  = fixed("The sender had never written with the tested account, so it was a real message request.")
	onStep2    = fixed("Step 2 of T120's list (held requests), which this build does not have. Run this part again once it is built.")
	onSkew     = fixed("This Mac's clock against Facebook's, to tell what was sent while the connector was off.")
	onControl  = fixed("A later message arrived, so the connection was alive; what had not come by then counts as never coming.")
	onVisible  = fixed("The tested account was closed on every other device.")
	onStandIn  = fixed("The stand-in for Just Bloom. What Just Bloom itself does with it is tested elsewhere, not here.")
	onMac      = fixed("This Mac. Cloudflare's machine is smaller and slower.")
	onWindow   = fixed("Where in the first seconds after a start each stop fell, which is random.")
	onDrop     = fixed("The connection was dropped first, because the connector keeps an unencrypted message it was pushed and tries it again itself.")
	onReset    = fixed("The connector reopens its encrypted connection 30 seconds after a refusal, as it does in use. The new connection was seen.")
	onOffered  = fixed("The ways Facebook offered on the screens of this sign-in.")
	onAccept   = fixed("The owner accepted the request only after pressing Enter.")
	onUnread   = fixed("The refused text could not be read, so another encrypted message may have been the one refused.")
	onInbox    = fixed("Every new connection loads the inbox page with the last messages of each chat, confirmed or not. So what comes then need not have been sent again: the reason says which it was.")
	onWatched  = fixed("It was looked at three times: at rest, after the sends, and after the restarts. It was not looked at in between.")
	onControl2 = fixed("With the chat open on the tested account's phone and somebody typing, the second account showed it as active, the Seen mark and the typing. And a text came live after each watch.")
	onSeen     = fixed("What Facebook sent after each start: the account in its inbox page, messagix's ConnectedEvent and whatsmeow's events.Connected.")
	onNothing  = fixed("Nothing else.")
	onFirstWay = fixed("How each text came first: with the inbox page, with what messagix hands over (its sync answers and pushes), or in the answer to the connector's fetch of the gap, also when that answer was pushed: a page of that chat and of the stretch that had been asked for.")
	onStep5    = fixed("Step 5 of T120's list reads on with this request. How far it has to read is not shown here.")
	onLater    = fixed("It was judged at the end, after the restarts, and after a later message had come on each of the two connections.")
	onHalfRead = fixed("The reading of past chats did not come to its end.")
)

// Why a verdict is what it is.
var (
	whySeen        = fixed("It happened as it should.")
	whySkipped     = fixed("It was left out, or the run ended before it.")
	whyNotArrived  = fixed("It was sent, and it did not reach the stand-in for Just Bloom.")
	whyNoChat      = fixed("The owner says there is no unencrypted chat and none can be started. He writes that beside the report, and accepts in the ticket that unencrypted chats are unproven, or customers wait.")
	whyNoCode      = fixed("No sign-in of this run was confirmed with a security code.")
	whyNotOffered  = fixed("Facebook did not offer approval on another device on the screens shown. Criterion 27 excepts that.")
	whyNotUsed     = fixed("Facebook offered approval on another device and no sign-in of this run used it.")
	whyFewer       = fixed("There were fewer restarts than criterion 27 asks for.")
	whyForced      = fixed("It did not end by itself after SIGTERM and had to be killed.")
	whyThin        = fixed("Between some stops no message came in this kind of chat, so those stops had nothing to lose.")
	whyCannotTell  = fixed("It arrived, and what came with it on that connection was not seen, so it cannot be said how it came back.")
	whyRetried     = fixed("A message that could not be decrypted came between the refusal and its arrival, so the sender's phone may have sent it again, and not Facebook.")
	whyBadBackup   = fixed("A message of the backup could not be decrypted.")
	whyFewSamples  = fixed("Too little was measured: no page was read meanwhile, or fewer than three samples were taken.")
	whyNoActive    = fixed("It was not seen that the second account shows the tested account as active, a Seen mark and typing when they are there. So that it showed none means nothing.")
	whyNotLive     = fixed("No text came live after the watch with both connections as they were when it began, so it is not known that the connector was connected during it.")
	whyTooFew      = fixed("It was not looked at all three times.")
	whyOneSide     = fixed("Only a received or only a sent message was tried.")
	whyNoPush      = fixed("After the deletion nothing came on the same connection: no push on Lightspeed's own stream, or, in an encrypted chat, no message on the encrypted connection. So it is not known that Facebook would have told of it.")
	whyStraight    = fixed("It came straight into the inbox, so it was no message request.")
	whyNotWritten  = fixed("It was not said whether the sender saw Delivered before it was accepted.")
	whyStopped     = fixed("Facebook stopped the session. Nothing more was tried.")
	whyNoConnect   = fixed("It could not connect, or not stay connected. That need not be Facebook, and nothing says that it was.")
	whyDied        = fixed("The connector ended by itself during the run.")
	whySlept       = fixed("The Mac slept during the run, so waits, counts and what was sent meanwhile cannot be relied on.")
	whyOff         = fixed("The connector was not running any more, so it was not asked. The folder with the sign-in was deleted.")
	whyWrongAcct   = fixed("The owner did not confirm that this is the account he means to test and that he accepts that Meta may lock or flag it.")
	whyRestart     = fixed("A restart did not connect again, came back as another user, or asked for a new sign-in.")
	whyBad         = fixed("At least one message could not be decrypted.")
	whyNone        = fixed("No message was sent, so nothing was shown.")
	whyMissing     = fixed("Messages that were sent did not arrive.")
	whyNotDown     = fixed("During at least one of these stops no message that arrived was sent while the connector was off, in one kind of chat or both, so no sync answer carried one.")
	whyNotRefused  = fixed("No commit of it was refused before the refusal ended, so it does not show a message sent again.")
	whyEarly       = fixed("It arrived although everything was refused. The refusal did not work: this is a defect of the proof.")
	whyNotAgain    = fixed("It was refused, and Facebook did not send it again.")
	whyOnlyBackup  = fixed("It was refused, and it came back from the backup only: Facebook did not send it again.")
	whyNoCounts    = fixed("Fewer than two heartbeats came, or none came after the last message.")
	whyLost        = fixed("The libraries dropped messages before the connector saw them.")
	whyAside       = fixed("Something was still set aside at the end.")
	whyWaiting     = fixed("Something was still waiting or undelivered at the end.")
	whyFull        = fixed("A bound was reached during the run.")
	whyNoPIN       = fixed("No PIN was entered, or none was accepted.")
	whyNoHistory   = fixed("The PIN was accepted, and no readable message came from the backup.")
	whyNoCodec     = fixed("It arrived, but its first bytes name no container or codec this proof knows.")
	whyNotMapped   = fixed("The text was sent, and the id Just Bloom holds for it was not shown to be the one Facebook uses.")
	whyNotTaken    = fixed("Facebook did not take the text, or it did not arrive on the second account.")
	whyWrongKind   = fixed("The message came, but not as the kind it is.")
	whyNoExpiry    = fixed("The message came without its expiry, so it would stay for ever.")
	whyStored      = fixed("The file of a view-once message was stored.")
	whyDelete      = fixed("Deleting for yourself reached the connector as an unsend for everyone.")
	whyNoControl   = fixed("No later message arrived, so it is not known whether the connection was alive.")
	whyNotCompare  = fixed("No message was found both pushed and in the backup.")
	whyOtherID     = fixed("A message had another id in the backup than when it was pushed.")
	whyOtherChat   = fixed("A message had the same id in the backup, under another chat than when it was pushed.")
	whyNotMeasure  = fixed("Nothing was measured.")
	whyEyeNo       = fixed("The owner saw it.")
	whyUnsure      = fixed("The owner was not asked, or is not sure.")
	whyHidden      = fixed("The tested account was open elsewhere, or the owner is not sure, so it could not be seen.")
	whyOtherOpen   = fixed("It is still shown as active after the connector signed out, so something else shows it.")
	whyBefore      = fixed("Something of the request reached the stand-in for Just Bloom before it was accepted.")
	whyLate        = fixed("Its message did not come after it was accepted, until the connector made a new connection. In use that can be 20 hours later.")
	whyDropped     = fixed("The connector says it dropped held requests.")
	whyLeftBehind  = fixed("The sign-out or the deletion of the folder did not finish.")
	whyNotOff      = fixed("At least one of the texts was sent after the connector was on again, so not all were sent while it was off.")
	whyFewSent     = fixed("Fewer texts were sent than the part asks for.")
	whyNoGap       = fixed("They all arrived, and none of them is known to have been fetched for the gap.")
	whyAllLoaded   = fixed("Facebook sent all 30, all 60 and all 120 by itself, with the inbox page or with what messagix handed over, so nothing had to be fetched for the gap. The owner accepts in the ticket that the gap fetch is unproven, or customers wait.")
	whyNoMore      = fixed("Facebook's range says that there is nothing before, so there was no further page to ask for. The owner accepts in the ticket that further pages are unproven, or customers wait. Then the first customers' Operations line is read for waiting every day for 14 days.")
	whyNoPlace     = fixed("It was not asked for: the owner had archived a chat, and Facebook named no place for the archive. The owner accepts in the ticket that a message that came while the connector was off, in a chat that was archived before the connector read it, may never reach Just Bloom, and that waiting does not show it; or customers wait.")
	whyNoChatThere = fixed("It was not asked for: Facebook named no place for the archive, and the owner had archived no chat. The library does not know the place, and nothing is guessed.")
	whyNotLooked   = fixed("The code screen offered another way, and nobody looked which ways there are.")
	whyNotAsked    = fixed("It was not asked for: there was no position to ask from.")
	whyFailedTask  = fixed("It was asked for, and Facebook answered that the request failed.")
	whyNoAnswer    = fixed("It was asked for, and no answer came that had a chat or a range of what was asked for.")
	whyRange       = fixed("It was asked for and answered, and a range came.")
	whyNoRange     = fixed("It was asked for and answered, and no range came.")
	whySameConn    = fixed("It came, and not on a new connection that was opened after the refusal. That Facebook sends again by itself on an open connection cannot be seen.")
	whySentAgain   = fixed("sent_again: it came with a new connection, and nothing that the connector had of that chat came with it.")
	whyRecovered   = fixed("recovered_by_load: it came with a new connection, and something that the connector already had of that chat came with it.")
	whyNoPages     = fixed("No page was read from the backup.")
	whyNotOnceOpen = fixed("The change of a chat to encryption was not observed. Criterion 27 excepts that: the fake tests it (criterion 13).")
	whyNoRestarts  = fixed("There were no restarts before it was judged.")
	whyStep2       = fixed("This build reads message requests: step 2 of T120's list is not built. What was seen is in the numbers and shows no rule. The second run shows it.")
	whyNotListed   = fixed("It was not asked, or the sign-in was not found in Facebook's list.")
	whyElsewhere   = fixed("It is listed in another place than MS69 says. The owner wrote the place down beside the report; MS69 is corrected before customers.")
	whyNothing     = fixed("Nothing tells the sign-in from the owner's phone in Facebook's list.")
	whyUnfinished  = fixed("It was seen. The run did not come to its end, and such a run passes nothing.")
	whyStoppedRun  = fixed("It was seen before Facebook stopped the session. A stopped run passes nothing.")
	whyNoSignIn    = fixed("There was no sign-in to end.")
)

// cannot is what no run of this proof can determine, whatever it reports.
var cannot = []string{
	fixed("Whether Facebook ended the sign-in. The library has no call for it: the owner removes it on Facebook himself."),
	fixed("How Facebook answers sign-ins and connections from Cloudflare's addresses, and over days. Criterion 28 does."),
	fixed("Memory and CPU of three accounts in one process, or in Cloudflare's container."),
	fixed("Whether the transcription service takes the voice messages. It is given none here."),
	fixed("What Just Bloom does with a delivery: review, notifications, unread counts, expiry, deletion. A stand-in takes the deliveries here."),
	fixed("Whether the connector wrongly took a chat for a group, a Page, spam or another folder. It then drops it unseen and confirms it; here it only looks like a message that did not arrive."),
	fixed("Messages the libraries drop without one of the known log lines, or that were counted only in memory when the process was killed."),
	fixed("Whether a stop fell exactly between Facebook's sync answer being confirmed and its messages being committed. Only whether a message is missing afterwards. No missing message is no proof that none can be."),
	fixed("Whether Facebook sends a message again by itself on a connection that stays open, in either kind of chat. There the connector keeps an unencrypted one and tries it again itself, and reopens the encrypted connection."),
	fixed("What becomes of a chat that got messages while the connector was off and is no longer among the first page's chats. The proof does not arrange such a chat."),
	fixed("Whether messagix's own sync answers and Facebook's pushes are the inbox load's or not: both are counted apart, and neither is a gap fetch."),
	fixed("Whether a connection was lost and came back between two looks at it, and what the libraries try again by themselves meanwhile."),
	fixed("Whether a message that came twice was sent twice by Facebook or read by the connector twice."),
	fixed("The limits of held requests (30 days, 1,000 messages, 2 MiB, and each chat's). No run reaches them, and a count of 0 does not test them."),
	fixed("Whether a request is held over a restart or for days."),
	fixed("Whether ids are equal for kinds of message that were not tried, or for messages older than this run."),
	fixed("Whether deleting for yourself arrives as an unsend from Messenger's other apps (web, desktop, another phone system)."),
	fixed("Whether a Seen mark, typing or activity shows to anyone but this second account, or at any time it was not looked at."),
	fixed("Whether a request that Lightspeed answered as failed, or a dial that Facebook closed without 429, meant a limit. They give no reason that is known. The dials are counted, and end the run when they are too many."),
	fixed("Whether Facebook answered a limit to what whatsmeow asks by itself (its keys, its receipts). It writes that to its log and tells nobody."),
	fixed("Whether the numbers, yes and no the owner typed are right."),
	fixed("What a security check, a lock or a limit would look like, unless Facebook asked for one in this run."),
}

type verdict struct {
	v   Verdict
	why string
}

func (o Outcome) skipped() bool { return o == NotRun || o == Skipped || o == "" }

// Every part is in every report, so its name can be put on the list once, here.
func init() {
	r := &Report{}
	r.judge()
	for _, c := range r.Checks {
		fixed(c.ID)
		fixed(c.What)
		fixed(c.Part)
	}
}

// judge fills Result, Checks and CannotDetermine from the rest of the report. The letters are criterion 27's.
func (r *Report) judge() {
	r.Checks, r.CannotDetermine = nil, cannot
	add := func(part, id, what string, v verdict, on ...string) *Check {
		r.Checks = append(r.Checks, Check{Part: part, ID: id, What: what, Verdict: v.v, Why: v.why, DependsOn: on})
		return &r.Checks[len(r.Checks)-1]
	}
	// plain excepts a part about an unencrypted chat that the two accounts cannot have.
	plain := func(c *Check) {
		if r.HasPlain == No && c.Verdict == NotObserved {
			c.Why, c.Excepted = whyNoChat, true
		}
	}
	ok := verdict{Pass, whySeen}
	out := verdict{NotObserved, whySkipped}
	fail := func(why string) verdict { return verdict{Fail, why} }
	none := func(why string) verdict { return verdict{NotObserved, why} }
	names := [2]string{"encrypted", "unencrypted"}
	restarted := r.Kills+r.Terms > 0

	// Whether it can be relied on at all.
	v := ok
	if r.NeedsPerson[connectFailed] > 0 || r.Ended == "could_not_connect" {
		v = none(whyNoConnect)
	} else if len(r.NeedsPerson) > 0 || r.Ended == "stopped_by_facebook" || slices.ContainsFunc(stopCodes, func(code string) bool { return r.SignInErrors[code] > 0 }) {
		v = fail(whyStopped)
	} else if !r.Connected {
		v = out
	}
	add("run", "not_stopped", "Facebook did not stop the session, limit the account or ask for a check", v, onMeta)
	v = ok
	if r.Deaths > 0 || r.Ended == "connector_died" {
		v = fail(whyDied)
	} else if !r.Connected {
		v = out
	}
	add("run", "connector_alive", "The connector did not end by itself", v, onMac)
	v = ok
	if r.SleptSeconds > 5 {
		v = none(whySlept)
	} else if !r.Connected {
		v = out
	}
	add("run", "awake", "The Mac stayed awake", v, onMac)

	// a. Sign-in.
	v = none(whyNoCode)
	if r.CodeUsed && r.AccountSaid {
		v = ok
	} else if r.CodeUsed {
		v = none(whyWrongAcct)
	}
	add("a", "sign_in_code", "A sign-in with a two-factor code (app, SMS, WhatsApp or backup code)", v, onMeta)
	v = none(whyNotUsed)
	switch {
	case r.Approved:
		v = ok
	case r.ApprovalOffered:
	case r.WaysShown || !r.OtherWay:
		v = none(whyNotOffered)
	default:
		v = none(whyNotLooked)
	}
	add("a", "sign_in_approval", "A sign-in approved on another device, if Facebook offers it", v, onMeta, onOffered).Excepted = v.why == whyNotOffered

	// b. Restarts.
	bad := r.OtherUser > 0 || r.NewSignIns > 0
	restart := func(done, connected, want int) verdict {
		switch {
		case bad || connected < done:
			return fail(whyRestart)
		case done == 0:
			return out
		case done < want:
			return none(whyFewer)
		}
		return ok
	}
	add("b", "restores_kill", "20 restores after SIGKILL, each connected as the same user with no new sign-in", restart(r.Kills, r.KillsConnected, wantKills), onMeta, onMac, onSeen)
	v = restart(r.Terms, r.TermsConnected, 1)
	if r.TermForced > 0 {
		v = fail(whyForced)
	}
	add("b", "restores_term", "1 restore after SIGTERM, which ended by itself within 20 seconds, the same", v, onMeta, onMac, onSeen)
	sent, got := [2]int{r.RestoreSentEncrypted, r.RestoreSentPlain}, [2]int{r.RestoreGotEncrypted, r.RestoreGotPlain}
	v = ok
	switch {
	case r.BadSent+r.Undecryptable+r.RestoreBad+r.HistoryBad+r.ImportBad+r.BackupBad > 0:
		v = fail(whyBad)
	case !restarted:
		v = out
	case sent[0]+sent[1] == 0:
		v = none(whyNone)
	}
	add("b", "restores_readable", "No undecryptable message in the whole run", v, onMeta, onNumbers)

	// c. Messages during the restarts.
	for k, name := range names {
		v = ok
		switch {
		case got[k] < sent[k]:
			v = fail(whyMissing)
		case !restarted:
			v = out
		case sent[k] == 0:
			v = none(whyNone)
		case r.EmptyWindows[k] > 0:
			v = none(whyThin)
		}
		c := add("c", "restarts_arrived_"+name, "Every message sent during the restarts arrived, "+name+" chat", v, onNumbers, onMeta, onStandIn)
		if k == 1 {
			plain(c)
		}
	}
	v = ok
	switch {
	case r.SyncStops > 0 && (r.SyncConnected < r.SyncStops || bad):
		v = fail(whyRestart)
	case r.SyncStops == 0:
		v = out
	case got[0]+got[1] < sent[0]+sent[1]:
		v = fail(whyMissing)
	case r.SyncStops < wantSyncStops:
		v = none(whyFewer)
	case r.SyncWhileDown == 0 || r.SyncEmpty > 0:
		v = none(whyNotDown)
	}
	add("c", "sync_answers", "Five stops in the first seconds after a start, each after a time off: nothing that was sent meanwhile is missing", v, onWindow, onSkew, onNumbers, onMeta)

	// d. A stretch longer than one load.
	v = out
	fetched, all := 0, len(r.Stretches) == len(stretches)
	for i, s := range r.Stretches {
		switch {
		case v.v == Fail, v.why == whyNotOff, v.why == whyFewSent, i > 0 && v.why == whySkipped: // nothing that came later makes up for it
		case s.Outcome.skipped():
			v, all = out, false
		case s.Arrived < s.Sent:
			v = fail(whyMissing)
		case s.Sent < stretches[min(i, len(stretches)-1)]:
			v, all = none(whyFewSent), false
		case s.Late > 0:
			v, all = none(whyNotOff), false
		default:
			v = none(whyNoGap)
		}
		fetched += s.ByGap
		all = all && s.ByLoad+s.ByPush == s.Sent
	}
	if v.why == whyNoGap && fetched > 0 {
		v = ok
	} else if v.why == whyNoGap && all {
		v = none(whyAllLoaded)
	}
	c := add("d", "stretch", "30 texts sent in an unencrypted chat while the connector was off arrive, some of them fetched for the gap", v, onMeta, onFirstWay, onStandIn)
	c.Excepted = v.why == whyAllLoaded
	plain(c)

	// d2. Reading on.
	for _, x := range []struct {
		id, what string
		p        provider.Reading
	}{
		{"read_archive", "A page of the archive was asked for, and Facebook answered", r.Archive},
		{"read_further", "A further page of the inbox was asked for, and Facebook answered", r.InboxPage},
	} {
		switch {
		case r.ReadOn.skipped():
			v = out
		case x.p.NoMore:
			v = none(whyNoMore)
		case x.p.NoPlace && r.Archived == Yes:
			v = none(whyNoPlace)
		case x.p.NoPlace:
			v = none(whyNoChatThere)
		case !x.p.Asked || x.p.First:
			v = none(whyNotAsked)
		case x.p.Failed:
			v = none(whyFailedTask)
		case !x.p.Answered:
			v = none(whyNoAnswer)
		case x.p.Range:
			v = verdict{Pass, whyRange}
		default:
			v = verdict{Pass, whyNoRange}
		}
		add("d2", x.id, x.what, v, onMeta, onStep5).Excepted = v.why == whyNoMore && x.id == "read_further" || v.why == whyNoPlace && x.id == "read_archive"
	}

	// e and f. Refusals.
	for _, x := range []struct {
		part, id, what string
		r              Resend
		on             []string
	}{
		{"e", "again_encrypted", "A message the vault refused comes again, readable, on a new encrypted connection of the same process, encrypted chat", r.RefusedEncrypted, []string{onMeta, onReset}},
		{"e", "again_kill_encrypted", "A message the vault refused comes again, readable, after a SIGKILL, encrypted chat", r.KilledEncrypted, []string{onMeta}},
		{"f", "back_unencrypted", "A message the vault refused arrives after a new connection in the same process, unencrypted chat", r.RefusedPlain, []string{onMeta, onDrop, onInbox}},
		{"f", "back_kill_unencrypted", "A message the vault refused arrives after a SIGKILL, unencrypted chat", r.KilledPlain, []string{onMeta, onInbox}},
	} {
		v = ok
		switch {
		case x.r.Outcome.skipped():
			v = out
		case x.r.Early:
			v = none(whyEarly)
		case x.r.Outcome == NotSeen && x.r.Refused == 0:
			v = fail(whyNotArrived)
		case x.r.Outcome == NotSeen:
			v = fail(whyNotAgain)
		case !x.r.Again:
			v = fail(whyOnlyBackup)
		case x.part == "e" && x.r.Bad > 0:
			v = fail(whyRetried)
		case x.r.Refused == 0:
			v = none(whyNotRefused)
		case !x.r.NewConn:
			v = none(whySameConn)
		case x.part == "f" && x.r.Way == sentAgain:
			v = verdict{Pass, whySentAgain}
		case x.part == "f" && x.r.Way == recoveredByLoad:
			v = verdict{Pass, whyRecovered}
		case x.part == "f":
			v = none(whyCannotTell)
		}
		if x.r.Refused > 0 && x.r.Refused == x.r.Unread {
			x.on = append(x.on, onUnread)
		}
		c := add(x.part, x.id, x.what, v, x.on...)
		if x.part == "f" {
			plain(c)
		}
	}

	// g. The connector's counts.
	counted := func(wrong bool, why string) verdict {
		switch {
		case wrong:
			return fail(why)
		case !r.EndCounted:
			return none(whyNoCounts)
		}
		return ok
	}
	add("g", "lost", "Nothing lost in the library", counted(r.LostTotal+r.Log["lost"] > 0, whyLost), onCommit, onLibrary)
	add("g", "set_aside", "Nothing set aside at the end", counted(r.EndCounted && r.EndSetAside > 0 || r.Log["set_aside"] > r.Log["redelivered"], whyAside), onCommit)
	add("g", "waiting", "Nothing waiting and nothing undelivered at the end", counted(r.EndCounted && (r.EndWaiting > 0 || r.Undelivered > 0), whyWaiting), onCommit)
	add("g", "bound", "Never at a bound", counted(r.EverFull || r.Log["intake_full"]+r.Log["set_aside_full"] > 0, whyFull), onCommit)

	// h. The import. Only what the backup itself gave counts, and only until the import ended.
	v = ok
	switch {
	case r.ImportBad > 0:
		v = fail(whyBadBackup)
	case !r.PINAccepted:
		v = none(whyNoPIN)
	case r.ImportPages == 0:
		v = none(whyNoPages)
	case r.ImportReadable == 0:
		v = none(whyNoHistory)
	}
	on := []string{onPIN, onBackup, onMeta}
	if !r.ImportDone {
		on = append(on, onHalfRead)
	}
	add("h", "history", "The PIN history import: a page was read, a message of it is readable, none is undecryptable", v, on...)
	for _, x := range []struct {
		id, what string
		l        Load
	}{
		{"load_idle", "Memory and CPU of one account, idle", r.Idle},
		{"load_importing", "Memory and CPU of one account, while pages were being read", r.Importing},
	} {
		v = ok
		if x.l.PeakMiB <= 0 || x.l.MeanMiB <= 0 {
			v = none(whyNotMeasure)
		} else if x.l.Samples < 3 || x.id == "load_importing" && r.ImportPages == 0 {
			v = none(whyFewSamples)
		}
		add("h", x.id, x.what, v, onMac)
	}

	// i. Content.
	for _, x := range []struct {
		id, what string
		v        Voice
		on       string
	}{
		{"voice_received", "A voice message from the customer, with its container and codec", r.VoiceIn, onMeta},
		{"voice_sent", "A voice message from the advocate's phone, with its container and codec", r.VoiceOut, onPhone},
	} {
		v = ok
		switch {
		case x.v.Outcome.skipped():
			v = out
		case x.v.Outcome == NotSeen:
			v = fail(whyNotArrived)
		case x.v.Container == "unknown" || x.v.Codec == "unknown" || x.v.Container == "":
			v = none(whyNoCodec)
		}
		add("i", x.id, x.what, v, x.on)
	}
	// One text sent from here in each kind of chat. One that went wrong is not outweighed by one that worked.
	for k, name := range names {
		v = out
		for _, s := range r.Sends {
			switch {
			case s.Plain != (k == 1) || v.v == Fail:
			case s.State != "accepted" || s.Arrived == NotSeen:
				v = fail(whyNotTaken)
			case s.Mapped == NotSeen:
				v = fail(whyNotMapped)
			case s.Arrived == Seen && s.Mapped == Seen:
				v = ok
			}
		}
		c := add("i", "text_sent_"+name, "A text sent from here arrives, with its id mapped, "+name+" chat", v, onEye, onPhone, onMeta)
		if k == 1 {
			plain(c)
		}
	}
	change := func(c Change, why string) verdict {
		switch {
		case c.Outcome.skipped():
			return out
		case c.Outcome == NotSeen && c.Reached:
			return fail(why)
		case c.Outcome == NotSeen:
			return fail(whyNotArrived)
		}
		return ok
	}
	for k, name := range names {
		c := add("i", "edit_"+name, "An edit is passed on with the new text, "+name+" chat", change(r.Edit[k], whyNotArrived), onMeta, onStandIn)
		if k == 1 {
			plain(c)
		}
	}
	add("i", "disappearing", "A message in a disappearing chat arrives with its expiry", change(r.Disappearing, whyNoExpiry), onPhone, onStandIn)
	v = change(r.ViewOnce, whyWrongKind)
	if r.ViewOnceSaved > 0 {
		v = fail(whyStored)
	}
	add("i", "view_once", "A view-once photo arrives as its line, with no file stored", v, onEye)
	v = none(whyNotOnceOpen)
	if r.OnceOpen == Yes && r.Edit[0].Reached {
		v = ok
	}
	add("i", "encryption_change", "The encrypted chat was once unencrypted, and its messages came", v, onPhone).Excepted = v.v == NotObserved

	// j. Ids.
	for _, x := range []struct {
		id, what      string
		same, differs int
	}{
		{"same_id_received", "A received message has the same id pushed and in the backup", r.SameIDs.Received, r.SameIDs.ReceivedDiffers},
		{"same_id_sent", "A sent message has the same id pushed and in the backup", r.SameIDs.Sent, r.SameIDs.SentDiffers},
	} {
		v = ok
		switch {
		case x.differs > 0:
			v = fail(whyOtherID)
		case r.SameIDs.OtherThread > 0:
			v = fail(whyOtherChat)
		case x.same == 0 && !r.PINAccepted:
			v = none(whyNoPIN)
		case x.same == 0:
			v = none(whyNotCompare)
		}
		add("j", x.id, x.what, v, onPIN, onBackup, onPhone)
	}

	// k. Unsends and deletes, judged at the end: after the restarts, and after a later message on each connection. Without
	// an unencrypted chat no message comes on the unencrypted connection; that it came up again stands for it.
	later := ok
	switch {
	case !restarted:
		later = none(whyNoRestarts)
	case r.Later[0] != Seen || r.HasPlain != No && r.Later[1] != Seen || r.HasPlain == No && !r.LaterPush:
		later = none(whyNoControl)
	}
	for k, name := range names {
		for _, x := range []struct {
			id, what string
			c        Change
		}{
			{"unsend_" + name, "An unsend for everyone of a received message is passed on, " + name + " chat", r.Unsend[k]},
			{"unsend_sent_" + name, "An unsend for everyone of a sent message is passed on, " + name + " chat", r.UnsendSent[k]},
		} {
			v = change(x.c, whyNotArrived)
			if v.why != whySkipped && later.v != Pass {
				v = later
			}
			c := add("k", x.id, x.what, v, onMeta, onStandIn, onLater)
			if k == 1 {
				plain(c)
			}
		}
		d := r.DeleteForYou[k]
		v = ok
		switch {
		case d.Received == Seen || d.Sent == Seen:
			v = fail(whyDelete)
		case d.Received.skipped() && d.Sent.skipped():
			v = out
		case d.Received.skipped() || d.Sent.skipped():
			v = none(whyOneSide)
		case d.Control != Seen:
			v = none(whyNoControl)
		case !d.Pushed || k == 0 && !d.Secret:
			v = none(whyNoPush)
		default:
			v = later
		}
		c := add("k", "delete_for_you_"+name, "Deleting for yourself does not reach the connector as an unsend, "+name+" chat", v, onPhone, onControl, onLater)
		c.Acceptable = v.v == Fail
		if k == 1 {
			plain(c)
		}
	}

	// l. Message requests. Until step 2 of T120's list is built there is no rule to show: whatever came is in the numbers.
	for _, name := range names {
		held, came := none(whySkipped), none(whySkipped)
		on := []string{onRequest, onAccept, onMeta}
		for _, q := range r.Requests {
			if q.Kind != name && !(q.Kind == "unknown" && q.Outcome == NotSeen) {
				continue
			}
			switch {
			case held.v == Fail:
			case q.Straight:
				held = none(whyStraight)
			case q.Before:
				held = fail(whyBefore)
			case q.Kind == "unknown":
			default:
				held = ok
			}
			switch {
			case q.Outcome == NotSeen && q.Late:
				came = fail(whyLate)
			case q.Outcome == NotSeen:
				came = fail(whyNotArrived) // of a request that never came the kind is not known: it counts for both
			case came.v == Fail:
			case q.Straight:
				came = none(whyStraight)
			case q.Before:
				came = none(whyBefore)
			case q.Outcome == Seen:
				came = ok
			}
		}
		if r.ReadsRequests {
			held, came = none(whyStep2), none(whyStep2)
			on = append(on, onStep2)
		}
		c := add("l", "request_before_"+name, "Nothing of a message request reaches Just Bloom before it is accepted, "+name, held, on...)
		if name == names[1] {
			plain(c)
		}
		c = add("l", "request_after_"+name, "Its message reaches Just Bloom after it is accepted, "+name, came, on...)
		if name == names[1] {
			plain(c)
		}
	}
	v = ok
	if len(r.Requests) == 0 {
		v = out
	}
	for _, q := range r.Requests {
		if q.Delivered != Yes && q.Delivered != No {
			v = none(whyNotWritten)
		}
	}
	on = []string{onCommit}
	delivered := []string{onEye}
	dropped := counted(r.RequestsDropped > 0, whyDropped)
	if r.ReadsRequests {
		v = none(whyStep2)
		if dropped.v != Fail {
			dropped = none(whyStep2)
		}
		on, delivered = append(on, onStep2), append(delivered, onStep2)
	}
	add("l", "request_delivered", "Whether the sender saw Delivered before it was accepted is written down", v, delivered...)
	add("l", "requests_dropped", "No held request was dropped by its limits (requestsDropped is 0)", dropped, on...)

	// m. What the second account sees. A "no" counts only with its control, and a "yes" not while the tested account was
	// open elsewhere.
	for _, x := range []struct {
		id, what string
		a        func(Watch) Answer
	}{
		{"no_seen_mark", "No Seen mark on the second account, the three times it was looked at", func(w Watch) Answer { return w.Seen }},
		{"no_typing", "No typing on the second account, the three times it was looked at", func(w Watch) Answer { return w.Typing }},
		{"not_active", "The tested account is not shown as active, the three times it was looked at", func(w Watch) Answer { return w.Active }},
	} {
		v = ok
		worse := func(n verdict) {
			if v.v == Pass {
				v = n
			}
		}
		when := map[string]bool{}
		for _, w := range r.Owner.Watched {
			when[w.When] = true
			switch a := x.a(w); {
			case a == Yes && w.Closed == Yes && x.id == "not_active" && r.Owner.ActiveAfter == Yes:
				worse(none(whyOtherOpen))
			case a == Yes && w.Closed == Yes:
				if v.v != Fail {
					v = fail(whyEyeNo)
				}
			case w.Closed != Yes:
				worse(none(whyHidden))
			case a != No:
				worse(none(whyUnsure))
			case !w.Live:
				worse(none(whyNotLive))
			case !w.control():
				worse(none(whyNoActive))
			}
		}
		if len(r.Owner.Watched) == 0 {
			v = none(whyUnsure)
		} else if v.v == Pass && len(when) < 3 {
			v = none(whyTooFew)
		}
		add("m", x.id, x.what, v, onEye, onVisible, onWatched, onControl2).Acceptable = v.v == Fail && x.id == "not_active"
	}

	// n. Facebook's list.
	v = none(whyNotListed)
	switch r.Owner.Listed {
	case "where_ms69_says":
		v = ok
	case "elsewhere":
		v = verdict{Pass, whyElsewhere}
	}
	add("n", "listed", "Where the sign-in stands in Facebook's list", v, onEye)
	v = none(whyNotListed)
	if r.Owner.ToldBy == "nothing" {
		v = fail(whyNothing)
	} else if slices.Contains([]string{"name", "device", "place", "time"}, r.Owner.ToldBy) {
		v = ok
	}
	add("n", "told_apart", "What tells the sign-in from the owner's phone", v, onEye)

	// The end.
	v = ok
	switch {
	case !r.Started:
		v = none(whyNoSignIn)
	case !r.FolderDeleted || r.Connected && !r.SignOutAsked && !r.NotRunning:
		v = fail(whyLeftBehind)
	case r.Connected && !r.SignOutAsked:
		v = none(whyOff)
	}
	add("run", "end", "It signed out on this Mac and deleted its folder, without connecting again", v, onNothing)

	r.Result = "pass"
	for i := range r.Checks {
		c := &r.Checks[i]
		// A run that did not come to its end passes nothing. What it had shown stays in the report.
		if c.Verdict == Pass && r.Ended != "finished" {
			c.Verdict, c.Why = NotObserved, whyUnfinished
			if r.Ended == "stopped_by_facebook" {
				c.Why = whyStoppedRun
			}
		}
		switch {
		case c.Verdict == Fail:
			r.Result = "fail"
		case c.Verdict == NotObserved && !c.Excepted && r.Result != "fail":
			r.Result = "incomplete"
		case c.Excepted && slices.Contains(needOwner, c.Why) && r.Result == "pass":
			r.Result = "pass_with_exceptions"
		}
	}
	switch {
	case r.ownersEnd():
		r.Result = "incomplete"
	case r.Ended != "finished" && r.Result != "fail":
		r.Result = "incomplete"
	}
}

// ownersEnd says whether the owner ended the run.
func (r *Report) ownersEnd() bool { return r.Ended == "interrupted" || r.Ended == "stopped_by_owner" }

// needOwner are the exceptions of criterion 27 that the owner has to accept in the ticket, or customers wait.
var needOwner = []string{whyNoChat, whyAllLoaded, whyNoMore, whyNoPlace}

var results = map[string]string{
	"pass":                 "PASS: everything criterion 27 asks for was seen.",
	"fail":                 "FAIL: at least one part failed. It goes back to dev.",
	"incomplete":           "INCOMPLETE: parts were not observed. They have not passed.",
	"pass_with_exceptions": "PASS, WITH EXCEPTIONS: the owner writes beside the report what is marked as excepted, and accepts it in the ticket, or customers wait.",
}

// firstRun is said of a build without step 2: it answers early, and criterion 27 does not pass on it.
const firstRun = "THE FIRST RUN: this build still reads message requests (step 2 is not built). Criterion 27 passes on the second run, with every part shown again on the build after steps 2 to 9."

var endings = map[string]string{
	"finished":            "The run came to its end.",
	"interrupted":         "The owner ended it with Ctrl-C, or the window was closed.",
	"signin_failed":       "The sign-in ended.",
	"wrong_account":       "The owner did not confirm that this is the account he means to test and that he accepts that Meta may lock or flag it.",
	"stopped_by_facebook": "FACEBOOK STOPPED THE SESSION. Nothing more was tried, and this run passes nothing. Look at facebook.com, and wait at least 24 hours before you decide on another run.",
	"could_not_connect":   "IT COULD NOT CONNECT, or not stay connected. That need not be Facebook: look at this Mac's network. Nothing more was tried, and this run passes nothing. The next run is at least 24 hours later all the same.",
	"connector_died":      "THE CONNECTOR ENDED BY ITSELF. That is a fault of the connector or of this Mac.",
	"stopped_by_owner":    "The owner ended it, because nothing came.",
	"failed":              "The proof itself failed.",
}

// headline is the result, and how it ended: a run that Facebook stopped must not read as a harmless one.
func (r *Report) headline() string {
	var b strings.Builder
	// That Facebook stopped the session comes first, before any result.
	b.WriteString(endings[r.Ended])
	for why := range r.NeedsPerson {
		b.WriteString(" (" + word(why) + ")")
	}
	if r.Reason != "" {
		b.WriteString(" (" + word(r.Reason) + ")")
	}
	b.WriteString("\n" + results[r.Result])
	if r.ownersEnd() && slices.ContainsFunc(r.Checks, func(c Check) bool { return c.Verdict == Fail }) {
		b.WriteString(" At least one part had failed before. That goes back to dev.")
	}
	if r.ReadsRequests {
		b.WriteString("\n" + firstRun)
	}
	return b.String()
}

// Text is the report for reading: the parts with their verdicts, what cannot be determined, and the numbers.
func (r *Report) Text() []byte {
	numbers := r.JSON()
	var b strings.Builder
	fmt.Fprintf(&b, "# T120 S2 proof: report\n\n%s\n\n", r.headline())
	b.WriteString("It holds numbers, yes or no, and fixed sentences. An item that is not observed has not passed, unless it is marked as excepted.\n\n## The parts of criterion 27\n")
	for _, c := range r.Checks {
		mark := strings.ToUpper(strings.ReplaceAll(string(c.Verdict), "_", " "))
		if c.Excepted {
			mark += " (excepted)"
		}
		if c.Acceptable {
			mark += " (the owner may accept it in the ticket)"
		}
		fmt.Fprintf(&b, "\n- **%s** %s: %s\n  - Why: %s\n  - Depends on: %s\n", mark, c.Part, c.What, c.Why, strings.Join(c.DependsOn, " "))
	}
	b.WriteString("\n## What this proof cannot determine\n\n")
	for _, s := range r.CannotDetermine {
		fmt.Fprintf(&b, "- %s\n", s)
	}
	fmt.Fprintf(&b, "\n## Numbers\n\n```json\n%s```\n", numbers)
	return []byte(b.String())
}

// Summary is the screen's short form: one line a part.
func (r *Report) Summary() string {
	r.judge()
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s\n\n", r.headline())
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%-13s %s: %s\n", strings.ToUpper(strings.ReplaceAll(string(c.Verdict), "_", " ")), c.Part, c.What)
		if c.Verdict != Pass {
			fmt.Fprintf(&b, "%-13s   %s\n", "", c.Why)
		}
	}
	return b.String()
}
