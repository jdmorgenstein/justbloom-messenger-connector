package proof

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	"go.mau.fi/whatsmeow/proto/waMsgTransport"
	"google.golang.org/protobuf/proto"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/fake"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/store"
)

// perfect is a run on a build that holds message requests, with nothing left out.
func perfect() *Report {
	r := newReport()
	again := Resend{Outcome: Seen, Refused: 1, Times: 1, Again: true, NewConn: true}
	back := again
	back.Way = sentAgain
	done := Change{Seen, true}
	r.Started, r.Connected, r.Ended, r.CodeUsed, r.ApprovalOffered, r.Approved, r.HasPlain = true, true, "finished", true, true, true, Yes
	r.PINAccepted, r.Chats, r.ChatsRead, r.Pages, r.HistoryItems = true, 1, 1, 1, 1
	r.Kills, r.KillsConnected, r.Terms, r.TermsConnected, r.SyncStops, r.SyncConnected, r.SyncWhileDown = 20, 20, 1, 1, 5, 5, 3
	r.RestoreSentEncrypted, r.RestoreGotEncrypted, r.RestoreSentPlain, r.RestoreGotPlain = 30, 30, 30, 30
	r.RefusedEncrypted, r.RefusedPlain, r.KilledEncrypted, r.KilledPlain = again, back, again, back
	r.KilledPlain.Way = recoveredByLoad
	r.EndCounted, r.Heartbeats = true, 9
	r.Stretches = []Stretch{{Outcome: Seen, Sent: 30, Arrived: 30, ByLoad: 30}, {Outcome: Seen, Sent: 60, Arrived: 60, ByLoad: 20, ByGap: 40}}
	r.Archived, r.WaysShown, r.LaterPush = Yes, true, true
	r.ReadOn, r.Archive, r.InboxPage = Seen, provider.Reading{Asked: true, Answered: true, Range: true, Chats: 1}, provider.Reading{Asked: true, Answered: true, Range: true, Chats: 3}
	r.VoiceIn, r.VoiceOut = Voice{Seen, "audio/mp4", "mp4", "aac", 9}, Voice{Seen, "audio/ogg", "ogg", "opus", 9}
	r.Sends = []Send{{State: "accepted", Arrived: Seen, Mapped: Seen}, {State: "accepted", Plain: true, Arrived: Seen, Mapped: Seen}}
	r.UnsendSent, r.Later, r.OnceOpen = [2]Change{done, done}, [2]Outcome{Seen, Seen}, Yes
	r.Unsend, r.Edit, r.Disappearing, r.ViewOnce = [2]Change{done, done}, [2]Change{done, done}, done, done
	r.DeleteForYou = [2]Delete{{NotSeen, NotSeen, Seen, true, true}, {NotSeen, NotSeen, Seen, true, true}}
	r.SameIDs = SameIDs{Received: 1, Sent: 1, SentFromHere: Seen}
	r.Idle, r.Importing = Load{60, 20, 30, 1, 60}, Load{60, 20, 30, 1, 60}
	r.SignInTried, r.AccountSaid = true, true
	r.ImportDone, r.ImportPages, r.ImportReadable = true, 1, 1
	for _, when := range []string{"at_rest", "after_the_sends", "after_the_restarts"} {
		r.Owner.Watched = append(r.Owner.Watched, Watch{when, Yes, No, No, No, true, Yes, Yes, Yes})
	}
	r.Owner.Listed, r.Owner.ToldBy = "where_ms69_says", "name"
	r.Requests = []Request{{Outcome: Seen, Kind: "encrypted", Delivered: No}, {Outcome: Seen, Kind: "unencrypted", Delivered: Yes}}
	r.SignOutAsked, r.FolderDeleted = true, true
	return r
}

// Criterion 27 passes only when every part does. Each fault here changes the parts it names, and no other.
func TestEachPartIsJudged(t *testing.T) {
	r := perfect()
	if r.judge(); r.Result != "pass" || len(r.Checks) != 54 {
		t.Fatalf("%s %d %s", r.Result, len(r.Checks), r.Summary())
	}
	covered := map[string]bool{}
	F, N := Fail, NotObserved
	for _, x := range []struct {
		name string
		do   func(*Report)
		want map[string]Verdict
	}{
		{"no code", func(r *Report) { r.CodeUsed = false }, map[string]Verdict{"sign_in_code": N}},
		{"approval not used", func(r *Report) { r.Approved = false }, map[string]Verdict{"sign_in_approval": N}},
		{"a restart that did not connect", func(r *Report) { r.KillsConnected = 19 }, map[string]Verdict{"restores_kill": F}},
		{"19 restarts", func(r *Report) { r.Kills, r.KillsConnected = 19, 19 }, map[string]Verdict{"restores_kill": N}},
		{"no polite restart", func(r *Report) { r.Terms, r.TermsConnected = 0, 0 }, map[string]Verdict{"restores_term": N}},
		{"another user", func(r *Report) { r.OtherUser = 1 }, map[string]Verdict{"restores_kill": F, "restores_term": F, "sync_answers": F}},
		{"a new sign-in", func(r *Report) { r.NewSignIns = 1 }, map[string]Verdict{"restores_kill": F, "restores_term": F, "sync_answers": F}},
		{"undecryptable", func(r *Report) { r.RestoreBad = 1 }, map[string]Verdict{"restores_readable": F}},
		{"one missing", func(r *Report) { r.RestoreGotEncrypted-- }, map[string]Verdict{"restarts_arrived_encrypted": F, "sync_answers": F}},
		{"one missing, unencrypted", func(r *Report) { r.RestoreGotPlain-- }, map[string]Verdict{"restarts_arrived_unencrypted": F, "sync_answers": F}},
		{"none sent", func(r *Report) { r.RestoreSentEncrypted, r.RestoreGotEncrypted = 0, 0 }, map[string]Verdict{"restarts_arrived_encrypted": N}},
		{"none sent, unencrypted", func(r *Report) { r.RestoreSentPlain, r.RestoreGotPlain = 0, 0 }, map[string]Verdict{"restarts_arrived_unencrypted": N}},
		{"nothing sent while off", func(r *Report) { r.SyncWhileDown = 0 }, map[string]Verdict{"sync_answers": N}},
		{"no sync stop", func(r *Report) { r.SyncStops, r.SyncConnected = 0, 0 }, map[string]Verdict{"sync_answers": N}},
		{"not sent again", func(r *Report) { r.RefusedEncrypted.Outcome = NotSeen }, map[string]Verdict{"again_encrypted": F}},
		{"from the backup", func(r *Report) { r.RefusedEncrypted.Again = false }, map[string]Verdict{"again_encrypted": F}},
		{"missing, unencrypted", func(r *Report) { r.RefusedPlain.Outcome, r.RefusedPlain.Way = NotSeen, missing }, map[string]Verdict{"back_unencrypted": F}},
		{"on no new connection", func(r *Report) { r.RefusedEncrypted.NewConn = false }, map[string]Verdict{"again_encrypted": N}},
		{"on no new connection, killed", func(r *Report) { r.KilledEncrypted.NewConn = false }, map[string]Verdict{"again_kill_encrypted": N}},
		{"on no new connection, unencrypted", func(r *Report) { r.RefusedPlain.NewConn, r.RefusedPlain.Way = false, "" }, map[string]Verdict{"back_unencrypted": N}},
		{"not sent again, killed", func(r *Report) { r.KilledEncrypted.Outcome = NotSeen }, map[string]Verdict{"again_kill_encrypted": F}},
		{"missing, killed, unencrypted", func(r *Report) { r.KilledPlain.Outcome, r.KilledPlain.Way = NotSeen, missing }, map[string]Verdict{"back_kill_unencrypted": F}},
		{"nothing was refused", func(r *Report) { r.KilledPlain.Refused = 0 }, map[string]Verdict{"back_kill_unencrypted": N}},
		{"not refused at all", func(r *Report) { r.RefusedPlain.Early = true }, map[string]Verdict{"back_unencrypted": N}},
		{"an undecryptable one on the way is no matter, unencrypted", func(r *Report) { r.RefusedPlain.Bad = 1 }, map[string]Verdict{}},
		{"lost", func(r *Report) { r.LostTotal = 1 }, map[string]Verdict{"lost": F}},
		{"set aside", func(r *Report) { r.EndSetAside = 1 }, map[string]Verdict{"set_aside": F}},
		{"waiting", func(r *Report) { r.EndWaiting = 1 }, map[string]Verdict{"waiting": F}},
		{"undelivered", func(r *Report) { r.Undelivered = 1 }, map[string]Verdict{"waiting": F}},
		{"full", func(r *Report) { r.EverFull = true }, map[string]Verdict{"bound": F}},
		{"no counts", func(r *Report) { r.EndCounted = false }, map[string]Verdict{"lost": N, "set_aside": N, "waiting": N, "bound": N, "requests_dropped": N}},
		{"half read", func(r *Report) { r.ImportDone = false }, map[string]Verdict{}},
		{"no page", func(r *Report) { r.ImportDone, r.ImportPages = false, 0 }, map[string]Verdict{"history": N, "load_importing": N}},
		{"one of it not readable", func(r *Report) { r.ImportBad = 1 }, map[string]Verdict{"history": F, "restores_readable": F}},
		{"nothing of it readable", func(r *Report) { r.ImportReadable, r.ImportBad = 0, 500 }, map[string]Verdict{"history": F, "restores_readable": F}},
		{"only what came another way", func(r *Report) { r.ImportReadable, r.HistoryItems = 0, 7 }, map[string]Verdict{"history": N}},
		{"undecryptable outside the restarts", func(r *Report) { r.Undecryptable = 7 }, map[string]Verdict{"restores_readable": F}},
		{"sigterm not obeyed", func(r *Report) { r.Terms, r.TermForced = 0, 1 }, map[string]Verdict{"restores_term": F}},
		{"a stretch with no message", func(r *Report) { r.EmptyWindows[0] = 1 }, map[string]Verdict{"restarts_arrived_encrypted": N}},
		{"a stretch with no message, unencrypted", func(r *Report) { r.EmptyWindows[1] = 1 }, map[string]Verdict{"restarts_arrived_unencrypted": N}},
		{"one stop with nothing sent while off", func(r *Report) { r.SyncEmpty = 1 }, map[string]Verdict{"sync_answers": N}},
		{"the sender sent it again", func(r *Report) { r.RefusedEncrypted.Bad = 1 }, map[string]Verdict{"again_encrypted": F}},
		{"the sender sent it again, killed", func(r *Report) { r.KilledEncrypted.Bad = 1 }, map[string]Verdict{"again_kill_encrypted": F}},
		{"intake full in the log", func(r *Report) { r.Log["intake_full"] = 3 }, map[string]Verdict{"bound": F}},
		{"set aside full in the log", func(r *Report) { r.Log["set_aside_full"] = 2 }, map[string]Verdict{"bound": F}},
		{"lost in the log", func(r *Report) { r.Log["lost"] = 2 }, map[string]Verdict{"lost": F}},
		{"only a received one deleted", func(r *Report) { r.DeleteForYou[0].Sent = Skipped }, map[string]Verdict{"delete_for_you_encrypted": N}},
		{"nothing pushed after a delete", func(r *Report) { r.DeleteForYou[1].Pushed = false }, map[string]Verdict{"delete_for_you_unencrypted": N}},
		{"nothing pushed after a delete, encrypted", func(r *Report) { r.DeleteForYou[0].Pushed = false }, map[string]Verdict{"delete_for_you_encrypted": N}},
		{"no encrypted message after a delete", func(r *Report) { r.DeleteForYou[0].Secret = false }, map[string]Verdict{"delete_for_you_encrypted": N}},
		{"no encrypted message after a delete in the other chat", func(r *Report) { r.DeleteForYou[1].Secret = false }, map[string]Verdict{}},
		{"a delete that came, with nothing pushed", func(r *Report) { r.DeleteForYou[0].Pushed, r.DeleteForYou[0].Received = false, Seen }, map[string]Verdict{"delete_for_you_encrypted": F}},
		{"undecryptable in a re-read backup", func(r *Report) { r.BackupBad = 1 }, map[string]Verdict{"restores_readable": F}},
		{"too few samples", func(r *Report) { r.Idle.Samples = 2 }, map[string]Verdict{"load_idle": N}},
		{"no page while measuring", func(r *Report) { r.ImportPages = 0 }, map[string]Verdict{"load_importing": N, "history": N}},
		{"seen with the account open elsewhere", func(r *Report) { r.Owner.Watched[1].Closed, r.Owner.Watched[1].Seen = No, Yes }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"looked at twice only", func(r *Report) { r.Owner.Watched = r.Owner.Watched[:2] }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"seen after the restarts", func(r *Report) { r.Owner.Watched[2].Seen = Yes }, map[string]Verdict{"no_seen_mark": F}},
		{"the control showed no activity", func(r *Report) { r.Owner.Watched[0].SawActive = No }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"the control showed no Seen mark", func(r *Report) { r.Owner.Watched[1].SawSeen = No }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"the control showed no typing", func(r *Report) { r.Owner.Watched[2].SawTyping = Unsure }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"a yes needs no control", func(r *Report) { r.Owner.Watched[1].Seen, r.Owner.Watched[1].SawSeen = Yes, No }, map[string]Verdict{"no_seen_mark": F, "no_typing": N, "not_active": N}},
		{"active after the sends only", func(r *Report) { r.Owner.Watched[1].Active, r.Owner.ActiveAfter = Yes, No }, map[string]Verdict{"not_active": F}},
		{"active with the account open elsewhere", func(r *Report) { r.Owner.Watched[1].Active, r.Owner.Watched[1].Closed = Yes, No }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"nothing live after the watch", func(r *Report) { r.Owner.Watched[2].Live = false }, map[string]Verdict{"no_seen_mark": N, "no_typing": N, "not_active": N}},
		{"straight into the inbox", func(r *Report) { r.Requests[0].Before, r.Requests[0].Straight = true, true }, map[string]Verdict{"request_before_encrypted": N, "request_after_encrypted": N}},
		{"straight into the inbox, and held there", func(r *Report) { r.Requests[0].Straight = true }, map[string]Verdict{"request_before_encrypted": N, "request_after_encrypted": N}},
		{"delivered not said", func(r *Report) { r.Requests[0].Delivered = Unsure }, map[string]Verdict{"request_delivered": N}},
		{"stopped by Facebook", func(r *Report) { r.NeedsPerson["signed_out"] = 1 }, map[string]Verdict{"not_stopped": F}},
		{"the connector died", func(r *Report) { r.Deaths = 1 }, map[string]Verdict{"connector_alive": F}},
		{"the Mac slept", func(r *Report) { r.SleptSeconds = 40 }, map[string]Verdict{"awake": N}},
		{"not confirmed", func(r *Report) { r.AccountSaid = false }, map[string]Verdict{"sign_in_code": N}},
		{"the connector was off at the end", func(r *Report) { r.SignOutAsked, r.NotRunning = false, true }, map[string]Verdict{"end": N}},
		{"no history", func(r *Report) { r.ImportReadable = 0 }, map[string]Verdict{"history": N}},
		{"no PIN", func(r *Report) { r.PINAccepted, r.SameIDs = false, SameIDs{} }, map[string]Verdict{"history": N, "same_id_received": N, "same_id_sent": N}},
		{"no voice", func(r *Report) { r.VoiceIn.Outcome = NotSeen }, map[string]Verdict{"voice_received": F}},
		{"unknown codec", func(r *Report) { r.VoiceOut.Codec = "unknown" }, map[string]Verdict{"voice_sent": N}},
		{"not sent", func(r *Report) { r.Sends[0].State = "unknown" }, map[string]Verdict{"text_sent_encrypted": F}},
		{"sent in one kind of chat only", func(r *Report) { r.Sends = r.Sends[:1] }, map[string]Verdict{"text_sent_unencrypted": N}},
		{"one of two not mapped", func(r *Report) {
			r.Sends = append([]Send{{State: "accepted", Arrived: Seen, Mapped: NotSeen}}, r.Sends...)
		}, map[string]Verdict{"text_sent_encrypted": F}},
		{"no unsend", func(r *Report) { r.Unsend[0].Outcome = NotSeen }, map[string]Verdict{"unsend_encrypted": F}},
		{"no unsend, unencrypted", func(r *Report) { r.Unsend[1].Outcome = Skipped }, map[string]Verdict{"unsend_unencrypted": N}},
		{"no edit", func(r *Report) { r.Edit[0].Outcome = NotSeen }, map[string]Verdict{"edit_encrypted": F}},
		{"no edit, unencrypted", func(r *Report) { r.Edit[1].Outcome = NotSeen }, map[string]Verdict{"edit_unencrypted": F}},
		{"delete for you", func(r *Report) { r.DeleteForYou[0].Received = Seen }, map[string]Verdict{"delete_for_you_encrypted": F}},
		{"delete for you of a sent one", func(r *Report) { r.DeleteForYou[1].Sent = Seen }, map[string]Verdict{"delete_for_you_unencrypted": F}},
		{"delete for you, no later message", func(r *Report) { r.DeleteForYou[1].Control = NotSeen }, map[string]Verdict{"delete_for_you_unencrypted": N}},
		{"no expiry", func(r *Report) { r.Disappearing.Outcome = NotSeen }, map[string]Verdict{"disappearing": F}},
		{"view once stored", func(r *Report) { r.ViewOnceSaved = 1 }, map[string]Verdict{"view_once": F}},
		{"another id", func(r *Report) { r.SameIDs.ReceivedDiffers = 1 }, map[string]Verdict{"same_id_received": F}},
		{"another id, sent", func(r *Report) { r.SameIDs.SentDiffers = 1 }, map[string]Verdict{"same_id_sent": F}},
		{"another thread", func(r *Report) { r.SameIDs.OtherThread = 1 }, map[string]Verdict{"same_id_received": F, "same_id_sent": F}},
		{"nothing to compare", func(r *Report) { r.SameIDs.Sent = 0 }, map[string]Verdict{"same_id_sent": N}},
		{"no idle", func(r *Report) { r.Idle = Load{} }, map[string]Verdict{"load_idle": N}},
		{"no import", func(r *Report) { r.Importing = Load{} }, map[string]Verdict{"load_importing": N}},
		{"seen mark", func(r *Report) { r.Owner.Watched[0].Seen = Yes }, map[string]Verdict{"no_seen_mark": F}},
		{"typing", func(r *Report) { r.Owner.Watched[0].Typing = Unsure }, map[string]Verdict{"no_typing": N}},
		{"active", func(r *Report) { r.Owner.Watched[0].Active, r.Owner.ActiveAfter = Yes, No }, map[string]Verdict{"not_active": F}},
		{"active by something else", func(r *Report) { r.Owner.Watched[0].Active, r.Owner.ActiveAfter = Yes, Yes }, map[string]Verdict{"not_active": N}},
		{"could not be seen", func(r *Report) { r.Owner.Watched[0].Active = Unsure }, map[string]Verdict{"not_active": N}},
		{"a request before", func(r *Report) { r.Requests[0].Before = true }, map[string]Verdict{"request_before_encrypted": F, "request_after_encrypted": N}},
		{"a request before, unencrypted", func(r *Report) { r.Requests[1].Before = true }, map[string]Verdict{"request_before_unencrypted": F, "request_after_unencrypted": N}},
		{"a request never came", func(r *Report) { r.Requests[1] = Request{Outcome: NotSeen, Kind: "unknown"} }, map[string]Verdict{"request_before_unencrypted": N, "request_after_encrypted": F, "request_after_unencrypted": F, "request_delivered": N}},
		{"a request that needed a new connection", func(r *Report) { r.Requests[1].Outcome, r.Requests[1].Late = NotSeen, true }, map[string]Verdict{"request_after_unencrypted": F}},
		{"one kind of request", func(r *Report) { r.Requests = r.Requests[:1] }, map[string]Verdict{"request_before_unencrypted": N, "request_after_unencrypted": N}},
		{"requests read by this build", func(r *Report) { r.ReadsRequests = true }, map[string]Verdict{"request_before_encrypted": N, "request_before_unencrypted": N, "request_after_encrypted": N, "request_after_unencrypted": N, "request_delivered": N, "requests_dropped": N}},
		{"a request before, in the first run", func(r *Report) { r.ReadsRequests, r.Requests[0].Before = true, true }, map[string]Verdict{"request_before_encrypted": N, "request_before_unencrypted": N, "request_after_encrypted": N, "request_after_unencrypted": N, "request_delivered": N, "requests_dropped": N}},
		{"dropped", func(r *Report) { r.RequestsDropped = 1 }, map[string]Verdict{"requests_dropped": F}},
		// d
		{"two stretches skipped", func(r *Report) { r.Stretches = []Stretch{{Outcome: Skipped, Sent: 30}} }, map[string]Verdict{"stretch": N}},
		{"no stretch", func(r *Report) { r.Stretches = nil }, map[string]Verdict{"stretch": N}},
		{"one of the stretch missing", func(r *Report) { r.Stretches[1].Arrived-- }, map[string]Verdict{"stretch": F}},
		{"one of the first stretch missing", func(r *Report) { r.Stretches[0].Arrived-- }, map[string]Verdict{"stretch": F}},
		{"nothing was fetched", func(r *Report) { r.Stretches[1].ByLoad, r.Stretches[1].ByGap = 60, 0 }, map[string]Verdict{"stretch": N}},
		{"nothing is known to be fetched", func(r *Report) { r.Stretches[1].ByGap = 0 }, map[string]Verdict{"stretch": N}},
		{"sent with the connector on", func(r *Report) { r.Stretches[1].Late = 1 }, map[string]Verdict{"stretch": N}},
		{"fewer than 30", func(r *Report) {
			r.Stretches = []Stretch{{Outcome: Seen, Sent: 5, Arrived: 5, ByGap: 5}}
		}, map[string]Verdict{"stretch": N}},
		{"one of the second stretch was never sent", func(r *Report) {
			r.Stretches[1] = Stretch{Outcome: NotSeen, Sent: 62, Arrived: 62, ByLoad: 20, ByGap: 42, NeverSent: 1}
		}, map[string]Verdict{}},
		{"too few were sent", func(r *Report) {
			r.Stretches[1] = Stretch{Outcome: NotSeen, Sent: 59, Arrived: 59, ByLoad: 19, ByGap: 40, NeverSent: 4}
		}, map[string]Verdict{"stretch": N}},
		{"the first was enough", func(r *Report) {
			r.Stretches = []Stretch{{Outcome: Seen, Sent: 30, Arrived: 30, ByLoad: 20, ByGap: 10}}
		}, map[string]Verdict{}},
		// d2
		{"pages left out", func(r *Report) { r.ReadOn = Skipped }, map[string]Verdict{"read_archive": N, "read_further": N}},
		{"archive not answered", func(r *Report) { r.Archive.Answered, r.Archive.Range = false, false }, map[string]Verdict{"read_archive": N}},
		{"archive has no place, and no chat is in it", func(r *Report) { r.Archive, r.Archived = provider.Reading{NoPlace: true}, No }, map[string]Verdict{"read_archive": N}},
		{"the archive's request failed", func(r *Report) { r.Archive.Failed = true }, map[string]Verdict{"read_archive": N}},
		{"answered without a range", func(r *Report) { r.Archive.Range, r.InboxPage.Range = false, false }, map[string]Verdict{}},
		{"only the first page was asked for", func(r *Report) { r.InboxPage.First = true }, map[string]Verdict{"read_further": N}},
		{"no further page asked for", func(r *Report) { r.InboxPage = provider.Reading{} }, map[string]Verdict{"read_further": N}},
		{"a page without an answer", func(r *Report) { r.InboxPage = provider.Reading{Asked: true} }, map[string]Verdict{"read_further": N}},
		// b, c, g
		{"one undecryptable that was never delivered", func(r *Report) { r.BadSent = 1 }, map[string]Verdict{"restores_readable": F}},
		{"one undecryptable in history", func(r *Report) { r.HistoryBad = 1 }, map[string]Verdict{"restores_readable": F}},
		{"four stops during the sync", func(r *Report) { r.SyncStops, r.SyncConnected = 4, 4 }, map[string]Verdict{"sync_answers": N}},
		{"set aside in the log", func(r *Report) { r.Log["set_aside"], r.Log["redelivered"] = 2, 1 }, map[string]Verdict{"set_aside": F}},
		{"set aside and delivered later", func(r *Report) { r.Log["set_aside"], r.Log["redelivered"] = 2, 2 }, map[string]Verdict{}},
		// i, k, n
		{"no change to encryption", func(r *Report) { r.OnceOpen = No }, map[string]Verdict{"encryption_change": N}},
		{"no unsend of a sent one", func(r *Report) { r.UnsendSent[0].Outcome = NotSeen }, map[string]Verdict{"unsend_sent_encrypted": F}},
		{"no unsend of a sent one, unencrypted", func(r *Report) { r.UnsendSent[1].Outcome = Skipped }, map[string]Verdict{"unsend_sent_unencrypted": N}},
		{"nothing later on one connection", func(r *Report) { r.Later[1] = NotSeen }, map[string]Verdict{"unsend_encrypted": N, "unsend_unencrypted": N, "unsend_sent_encrypted": N, "unsend_sent_unencrypted": N, "delete_for_you_encrypted": N, "delete_for_you_unencrypted": N}},
		{"a delete that came needs nothing later", func(r *Report) { r.Later[0], r.DeleteForYou[0].Sent = NotSeen, Seen }, map[string]Verdict{"unsend_encrypted": N, "unsend_unencrypted": N, "unsend_sent_encrypted": N, "unsend_sent_unencrypted": N, "delete_for_you_encrypted": F, "delete_for_you_unencrypted": N}},
		{"not in the list", func(r *Report) { r.Owner.Listed, r.Owner.ToldBy = "not_found", "not_asked" }, map[string]Verdict{"listed": N, "told_apart": N}},
		{"listed elsewhere", func(r *Report) { r.Owner.Listed = "elsewhere" }, map[string]Verdict{}},
		{"nothing tells it", func(r *Report) { r.Owner.ToldBy = "nothing" }, map[string]Verdict{"told_apart": F}},
		{"folder left", func(r *Report) { r.FolderDeleted = false }, map[string]Verdict{"end": F}},
		{"not signed out", func(r *Report) { r.SignOutAsked = false }, map[string]Verdict{"end": F}},
	} {
		r := perfect()
		x.do(r)
		r.judge()
		want := "pass"
		for _, c := range r.Checks {
			expect, named := x.want[c.ID]
			if !named {
				expect = Pass
			} else {
				covered[c.ID] = true
			}
			if expect == N && want == "pass" && !c.Excepted {
				want = "incomplete"
			}
			if c.Verdict != expect {
				t.Errorf("%s: %s is %s", x.name, c.ID, c.Verdict)
			}
			if c.Verdict == Fail {
				want = "fail"
			}
			if len(c.DependsOn) == 0 || c.Why == "" {
				t.Errorf("%s says not why, or on what it depends", c.ID)
			}
		}
		if r.Result != want {
			t.Errorf("%s: %s, not %s", x.name, r.Result, want)
		}
	}
	for _, c := range r.Checks {
		if !covered[c.ID] {
			t.Errorf("no fault reaches %s", c.ID)
		}
	}
	r = perfect()
	r.RefusedEncrypted.Unread = 1
	r.KilledEncrypted.Refused = 2
	r.KilledEncrypted.Unread = 1
	if r.judge(); !slices.Contains(find(t, r, "again_encrypted").DependsOn, onUnread) || slices.Contains(find(t, r, "again_kill_encrypted").DependsOn, onUnread) {
		t.Error("a refusal whose text was not seen says so")
	}
	// The exceptions of criterion 27, exactly, and what never counts as one.
	for _, x := range []struct {
		name string
		do   func(*Report)
		id   string // excepted, or not
		want string
	}{
		{"approval that Facebook did not offer", func(r *Report) { r.Approved, r.ApprovalOffered = false, false }, "sign_in_approval", "pass"},
		{"the change to encryption", func(r *Report) { r.OnceOpen = No }, "encryption_change", "pass"},
		{"the load brought all 120 as well", func(r *Report) {
			r.Stretches = []Stretch{{Seen, 30, 30, 30, 0, 0, 0, 0}, {Seen, 60, 60, 50, 10, 0, 0, 0}, {Seen, 120, 120, 120, 0, 0, 0, 0}}
		}, "stretch", "pass_with_exceptions"},
		{"no further page to ask for", func(r *Report) { r.InboxPage = provider.Reading{NoMore: true} }, "read_further", "pass_with_exceptions"},
		{"no unencrypted chat", func(r *Report) {
			r.HasPlain, r.RestoreSentPlain, r.RestoreGotPlain, r.RefusedPlain, r.KilledPlain, r.Stretches = No, 0, 0, Resend{Outcome: NotRun}, Resend{Outcome: NotRun}, nil
			r.Unsend[1], r.UnsendSent[1], r.Edit[1], r.DeleteForYou[1], r.Requests = Change{Outcome: NotRun}, Change{Outcome: NotRun}, Change{Outcome: NotRun}, Delete{Received: NotRun, Sent: NotRun, Control: NotRun}, r.Requests[:1]
			r.Sends, r.Later[1], r.LaterPush = r.Sends[:1], NotRun, true
		}, "back_unencrypted", "pass_with_exceptions"},
		{"approval that was offered and not used", func(r *Report) { r.Approved = false }, "", "incomplete"},
		{"the load brought only the 60 as well", func(r *Report) {
			r.Stretches = []Stretch{{Seen, 30, 30, 30, 0, 0, 0, 0}, {Seen, 60, 60, 60, 0, 0, 0, 0}}
		}, "", "incomplete"},
		{"one of the 120 came nobody knows how", func(r *Report) {
			r.Stretches = []Stretch{{Seen, 30, 30, 30, 0, 0, 0, 0}, {Seen, 60, 60, 60, 0, 0, 0, 0}, {Seen, 120, 120, 119, 0, 0, 0, 0}}
		}, "", "incomplete"},
		{"Facebook named no place for the archive", func(r *Report) { r.Archive, r.Archived = provider.Reading{NoPlace: true}, Yes }, "read_archive", "pass_with_exceptions"},
		{"no archived chat", func(r *Report) { r.Archive, r.Archived = provider.Reading{NoPlace: true}, No }, "", "incomplete"},
		{"perhaps an archived chat", func(r *Report) { r.Archive, r.Archived = provider.Reading{NoPlace: true}, Unsure }, "", "incomplete"},
		{"an inbox with no place", func(r *Report) { r.InboxPage, r.Archived = provider.Reading{NoPlace: true}, Yes }, "", "incomplete"},
		{"approval not looked for", func(r *Report) { r.Approved, r.ApprovalOffered, r.WaysShown, r.OtherWay = false, false, false, true }, "", "incomplete"},
		{"approval not offered, and no list but no other way", func(r *Report) { r.Approved, r.ApprovalOffered, r.WaysShown, r.OtherWay = false, false, false, false }, "sign_in_approval", "pass"},
		{"nothing before in the archive", func(r *Report) { r.Archive = provider.Reading{NoMore: true} }, "", "incomplete"},
		{"an unencrypted chat that may exist", func(r *Report) { r.HasPlain, r.RefusedPlain = Unsure, Resend{Outcome: NotRun} }, "", "incomplete"},
	} {
		r = perfect()
		x.do(r)
		r.judge()
		if r.Result != x.want {
			t.Errorf("%s: %s", x.name, r.Summary())
		}
		for _, c := range r.Checks {
			if x.id != "" && c.ID == x.id && !c.Excepted || x.id == "" && c.Excepted {
				t.Errorf("%s: %s excepted %v", x.name, c.ID, c.Excepted)
			}
		}
	}
	// A run the owner ends is incomplete, and one Facebook stopped has failed. Neither passes anything, and what was shown stays.
	for ended, want := range map[string]string{"interrupted": "incomplete", "stopped_by_owner": "incomplete", "stopped_by_facebook": "fail", "connector_died": "fail", "failed": "incomplete", "signin_failed": "incomplete"} {
		for _, broken := range []bool{false, true} {
			r = perfect()
			r.Ended = ended
			if broken {
				r.RefusedEncrypted.Outcome, want = NotSeen, map[string]string{"interrupted": "incomplete", "stopped_by_owner": "incomplete"}[ended]
				if want == "" {
					want = "fail"
				}
			}
			r.judge()
			if r.Result != want {
				t.Errorf("%s %v: %s", ended, broken, r.Result)
			}
			for _, c := range r.Checks {
				if c.Verdict == Pass {
					t.Errorf("%s: %s passes", ended, c.ID)
				}
			}
			if broken && find(t, r, "again_encrypted").Verdict != Fail {
				t.Errorf("%s hides a fail", ended)
			}
			text := r.Summary()
			if broken && r.ownersEnd() && !strings.Contains(text, "At least one part had failed") {
				t.Errorf("%s: %s", ended, text)
			}
			if !strings.Contains(string(r.JSON()), `"sent": 60`) {
				t.Error("what was shown is gone")
			}
			if first := strings.TrimSpace(text); ended == "stopped_by_facebook" && (!strings.HasPrefix(first, "FACEBOOK STOPPED THE SESSION") || !strings.HasPrefix(strings.TrimPrefix(string(r.Text()), "# T120 S2 proof: report\n\n"), "FACEBOOK STOPPED") || !strings.HasPrefix(string(r.JSON()), "{\n  \"ended\": \"stopped_by_facebook\"")) {
				t.Errorf("%s", first)
			}
		}
	}
	// The first run says that it is one.
	r = perfect()
	r.ReadsRequests = true
	if r.judge(); r.Result != "incomplete" || !strings.Contains(r.Summary(), firstRun) || !strings.Contains(string(r.Text()), firstRun) {
		t.Error("the first run says what it is")
	}
	// A run that did nothing passes nothing.
	r = newReport()
	r.judge()
	for _, c := range r.Checks {
		if c.Verdict != NotObserved {
			t.Errorf("%s is %s with nothing done", c.ID, c.Verdict)
		}
	}
}

// A report that had a word of its own would lose it: everything in a full one is on the list.
func TestEverySentenceOfTheReportIsOnTheList(t *testing.T) {
	r := perfect()
	for _, text := range []string{string(r.JSON()), string(r.Text())} {
		if strings.Contains(text, `"other"`) || !strings.Contains(text, cannot[0]) {
			t.Fatalf("%s", text)
		}
	}
	for _, x := range []sight{{K: "push", Folder: "requests"}, {K: "page", Folder: "unknown"}, {K: "backup", Folder: "inbox"}, {K: "row", Row: "req"}, {K: "row", Row: "in"}} {
		if x.how() == "other" {
			t.Fatalf("%+v", x)
		}
	}
}

// This build's own rule: it changes by itself when step 2 is built, and the proof with it.
func TestWhetherRequestsAreReadIsTheFiltersOwnAnswer(t *testing.T) {
	th := fake.DirectThread("2", "2", "")
	th.Folder = provider.FolderRequests
	if readsRequests() != filter.Keep(th, "1") {
		t.Fatal("not the filter's answer")
	}
}

func TestTheTestTextsAreFoundAndNothingElse(t *testing.T) {
	word := newTexts("k7q")
	for text, want := range map[string]int{"k7q 7": 7, " K7Q12 \n": 12, "K7 q1": 1, "k7q": 0, "k7q 12 thanks": 0, "7": 0, cText: 0, "xk7q7": 0, "k8q 7": 0, "jbtest7": 0} {
		if got := word.code(text); got != want {
			t.Errorf("%q: %d", text, got)
		}
	}
	waiting, _ := json.Marshal(map[string]any{"thread": cPeer, "events": []provider.Event{{Kind: provider.EventMessage, Message: &provider.Message{ID: "mid.x", Content: fake.Text("k7q 31")}}}})
	if got := word.codesIn(waiting); !slices.Equal(got, []int{31}) {
		t.Fatal(got)
	}
}

// encryptedText is what whatsmeow decrypts of a text in an encrypted chat.
func encryptedText(t *testing.T, text string) []byte {
	t.Helper()
	must := func(m proto.Message) []byte {
		raw, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	app := must(&waConsumerApplication.ConsumerApplication{Payload: &waConsumerApplication.ConsumerApplication_Payload{Payload: &waConsumerApplication.ConsumerApplication_Payload_Content{Content: &waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_MessageText{MessageText: &waCommon.MessageText{Text: proto.String(text)}}}}}})
	msg := must(&waMsgApplication.MessageApplication{Payload: &waMsgApplication.MessageApplication_Payload{Content: &waMsgApplication.MessageApplication_Payload_SubProtocol{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload{SubProtocol: &waMsgApplication.MessageApplication_SubProtocolPayload_ConsumerMessage{ConsumerMessage: &waCommon.SubProtocol{Payload: app, Version: proto.Int32(1)}}}}}})
	return must(&waMsgTransport.MessageTransport{Payload: &waMsgTransport.MessageTransport_Payload{ApplicationPayload: &waCommon.SubProtocol{Payload: msg, Version: proto.Int32(2)}}})
}

// With the connector's real store over this vault: a refused decryption is seen, with the text it was of. No row of it stays.
func TestARefusedDecryptionIsSeen(t *testing.T) {
	var out strings.Builder
	v, err := OpenVault(t.TempDir(), random(32))
	if err != nil {
		t.Fatal(err)
	}
	v.seen = newObserver(&out, random(32), newTexts("k7q"))
	st := store.New(nil, v)
	ctx := context.Background()
	decrypt := func(text string) error {
		return st.DoDecryptionTxn(ctx, func(ctx context.Context) error {
			return st.PutBufferedEvent(ctx, [32]byte{1}, encryptedText(t, text), time.Now())
		})
	}
	refuse := strings.TrimSuffix(v.path, vaultFile) + refuseFile
	if err := writeSynced(refuse, nil); err != nil {
		t.Fatal(err)
	}
	if decrypt("k7q 44") == nil || decrypt(cText) == nil {
		t.Fatal("it was not refused")
	}
	if !strings.Contains(out.String(), `"k":"refused","c":44,"w":"text"`) || !strings.Contains(out.String(), `{"k":"refused","w":"text"}`) {
		t.Fatal(out.String())
	}
	clean(t, "what the child tells its parent", out.String())
}

// The child tells its parent numbers, fixed words and keyed hashes.
func TestASightHoldsNoIDAndNoText(t *testing.T) {
	var out strings.Builder
	f := fake.New(nil)
	o := newObserver(&out, random(32), newTexts("k7q"))
	w := observe(f, o, 0, nil)
	th := fake.DirectThread(cPeer, cPeer, cName)
	th.Folder = provider.FolderRequests
	f.PushThread(th)
	f.PushMessage(f.MessageIn(th, "mid.$cAAA", fake.Text(cText)))
	f.PushMessage(f.MessageIn(th, "42", fake.Text("K7q 9")))
	for range 3 {
		<-w.Events()
	}
	clean(t, "a sight", out.String())
	var got []sight
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var x sight
		if json.Unmarshal([]byte(strings.TrimPrefix(line, seeLine)), &x) != nil {
			t.Fatal(line)
		}
		got = append(got, x)
	}
	if len(got) != 2 || !got[0].Plain || got[0].Code != 0 || got[1].Plain || got[1].Code != 9 || got[1].how() != "push_requests" || got[0].M == got[1].M || got[0].M != o.hash("mid.$cAAA") {
		t.Fatalf("%+v", got)
	}
	if newObserver(nil, random(32), newTexts("k7q")).hash("42") == got[1].M {
		t.Fatal("the hash has no key")
	}
}

func TestTheSameIDIsComparedEachWay(t *testing.T) {
	s := newSights()
	for _, x := range []sight{
		{K: "push", M: "a", R: "ta"}, {K: "backup", M: "a", R: "ta"}, // received, the same
		{K: "push", M: "b", R: "tb", Self: true}, {K: "backup", M: "b", R: "tb", Self: true}, // sent, the same
		{K: "push", M: "c", R: "tc"}, {K: "backup", M: "c", R: "uc"}, // another thread
		{K: "push", M: "d", Code: 1}, {K: "backup", M: "e", Code: 1}, // received, another id
		{K: "push", M: "f", Code: 2, Self: true}, {K: "backup", M: "g", Code: 2, Self: true}, // sent, another id
		{K: "push", M: "h", Code: 3}, {K: "backup", M: "i"}, // in one of the two only
		{K: "push", M: "mid.j", Code: 4, Plain: true}, {K: "backup", M: "k", Code: 4}, // an unencrypted one is in no backup
	} {
		x.Sent = time.Now().UnixMilli()
		s.add(x)
	}
	s.add(sight{K: "backup", M: "old", Code: 3, Sent: time.Now().Add(-time.Hour).UnixMilli()}) // of a run before
	if got := s.same(); got != (SameIDs{Received: 1, Sent: 1, OtherThread: 1, ReceivedDiffers: 1, SentDiffers: 1}) {
		t.Fatalf("%+v", got)
	}
}

func TestReadingTheBackupAgainTouchesOnlyChatsWithLiveMessages(t *testing.T) {
	ctx := context.Background()
	v, _ := OpenVault(t.TempDir(), random(32))
	if err := reread(ctx, v); err != nil {
		t.Fatal("with no import there is nothing to do:", err)
	}
	_ = v.Commit(ctx, map[string][]byte{"s:import": []byte(`{"done":2,"total":2,"before":{"1":"9"},"read":{"1":true,"2":true},"started":true,"ended":true}`), "c:1": []byte("5")}, nil)
	if err := reread(ctx, v); err != nil {
		t.Fatal(err)
	}
	rows, _ := v.Load(ctx)
	var imp struct {
		Done, Total    int
		Before         map[string]string
		Read           map[string]bool
		Started, Ended bool
	}
	if json.Unmarshal(rows["s:import"], &imp) != nil || imp.Read["1"] || !imp.Read["2"] || len(imp.Before) != 0 || imp.Ended || !imp.Started || imp.Total != 2 {
		t.Fatalf("%s", rows["s:import"])
	}
}

// The stand-in backend: requestsDropped, a state that needs a person, and anything of a person before it should be there.
func TestTheStandInReadsWhatTheProofNeeds(t *testing.T) {
	c := newCRM("s", "t", newTexts("k7q"))
	post := func(body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, c.prefix, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer t")
		w := httptest.NewRecorder()
		if c.ServeHTTP(w, r); w.Code != 200 || w.Header().Get("X-JustBloom-Delivery") != "ok" {
			t.Fatal(w.Code)
		}
	}
	post(`{"type":"heartbeat","challenges":2,"intake":{"setAside":1,"waiting":2,"lost":3,"full":false,"requestsDropped":4}}`)
	post(`{"type":"heartbeat","intake":{"setAside":0,"waiting":0,"lost":0,"full":true}}`)
	if c.n.RequestsDropped != 4 || c.n.Challenges != 2 || c.beats != 2 || c.intake.MostAside != 1 || c.intake.Lost != 3 || !c.full || c.intake.SetAside != 0 {
		t.Fatalf("%+v", c.intake)
	}
	now := time.Now().UnixMilli()
	item := func(body string, at int64) {
		post(fmt.Sprintf(`{"type":"messages","historical":true,"items":[{"remoteId":"5:mid.1","peerId":"5","direction":"inbound","kind":"text","body":"%s","sentAt":%d,"expiresAt":%d}]}`, body, at, at+1000))
	}
	item("k7q 3", now)
	if c.mark(3) != nil {
		t.Fatal("a text that was not asked for was taken")
	}
	c.expect(3)
	item("k7q 3", now-int64(time.Hour/time.Millisecond))
	if c.mark(3) != nil || !c.people[digest("6")].IsZero() {
		t.Fatal("a text from before it was asked for was taken")
	}
	item("k7q 3", now)
	m := c.mark(3)
	if m == nil || !m.history || m.live || !m.plain || m.expiresAt != now+1000 || c.people[digest("5")].IsZero() || c.unsent(3) {
		t.Fatalf("%+v", m)
	}
	post(`{"type":"edited","peerId":"5","messageId":"mid.1","body":"k7q 4"}`)
	post(`{"type":"deleted","peerId":"5","messageIds":["mid.1"]}`)
	if c.mark(3).editedTo != 4 || !c.unsent(3) {
		t.Fatal("an edit or an unsend was not seen")
	}
	post(`{"type":"state","state":"check_needed"}`)
	if c.stopped != "check_needed" {
		t.Fatal(c.stopped)
	}
}

// The numbers sent during the restarts: each is counted once, and a message too many never makes up for one that is missing.
func TestTheNumbersAreCountedOnceEach(t *testing.T) {
	c := newCRM("s", "t", newTexts("k7q"))
	c.bind("7")
	now := time.Now().UnixMilli()
	for i, body := range []string{"k7q 1001", "k7q 1002", " k7q 1002 ", "k7q 1004", "k7q 1005", "hello", "1003", "k7q 2003", "k7q 1009"} {
		id := string(rune('a' + i))
		if body == " k7q 1002 " {
			id = "b" // the same message again
		}
		c.item(normalize.Item{RemoteID: "7:" + id, PeerID: "7", Direction: "inbound", Kind: normalize.KindText, Body: body, SentAt: now}, false)
	}
	// Of a run before, of somebody who is not under test, and sent by the account itself: none of them fills the gap.
	c.item(normalize.Item{RemoteID: "7:x", PeerID: "7", Direction: "inbound", Body: "k7q 1003", SentAt: now - int64(time.Hour/time.Millisecond)}, true)
	c.item(normalize.Item{RemoteID: "8:y", PeerID: "8", Direction: "inbound", Body: "k7q 1003", SentAt: now}, false)
	c.item(normalize.Item{RemoteID: "7:z", PeerID: "7", Direction: "outbound", Body: "k7q 1003", SentAt: now}, false)
	if got, history, twice := c.arrived(0, 5); got != 4 || history != 0 || twice != 1 || c.odd != 1 {
		t.Fatal(got, history, twice, c.odd)
	}
	if got, _, _ := c.arrived(1, 5); got != 0 {
		t.Fatal("of the wrong kind of chat")
	}
}

// Held rows count, whatever they hold: how they are written is not built yet.
func TestHeldRequestRowsAreCounted(t *testing.T) {
	var out strings.Builder
	v, _ := OpenVault(t.TempDir(), random(32))
	v.seen = newObserver(&out, random(32), newTexts("k7q"))
	_ = v.Commit(context.Background(), map[string][]byte{"s:req:1": []byte("sealed"), "s:account": []byte(cSelf)}, nil)
	s := newSights()
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var x sight
		_ = json.Unmarshal([]byte(strings.TrimPrefix(line, seeLine)), &x)
		s.add(x)
	}
	if s.held != 1 {
		t.Fatal(out.String())
	}
}
