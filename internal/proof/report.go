package proof

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

// Outcome of one thing the owner was asked to do.
type Outcome string

// Outcomes.
const (
	NotRun  Outcome = "not_run"
	Seen    Outcome = "seen"
	NotSeen Outcome = "not_seen"
	Skipped Outcome = "skipped"
)

// Answer is what the owner says he saw.
type Answer string

// Answers.
const (
	NotAsked Answer = "not_asked"
	Yes      Answer = "yes"
	No       Answer = "no"
	Unsure   Answer = "unsure"
)

// Voice is one voice message's file, never its sound: the container and codec its first bytes say.
type Voice struct {
	Outcome   Outcome `json:"outcome"`
	MIME      string  `json:"mime"`
	Container string  `json:"container"`
	Codec     string  `json:"codec"`
	Bytes     int     `json:"bytes"`
}

// Load is the child's memory and CPU over a while.
type Load struct {
	Seconds    int     `json:"seconds"`
	MeanMiB    float64 `json:"meanMiB"`
	PeakMiB    float64 `json:"peakMiB"`
	CPUPercent float64 `json:"cpuPercent"`
	Samples    int     `json:"samples"`
}

// Report is everything the proof writes down: numbers, yes or no, and words
// from fixed lists. There is no field a text, a name, an id, a cookie or a
// code could go into; Safe checks every string against the lists once more.
type Report struct {
	// What the owner reads first: how it ended, one word for the whole, the parts of criterion 27, and what no run can show.
	Ended           string   `json:"ended"`  // finished, interrupted, signin_failed, wrong_account, stopped_by_facebook, could_not_connect, connector_died, stopped_by_owner, failed
	Result          string   `json:"result"` // pass, fail, incomplete, pass_with_exceptions
	Checks          []Check  `json:"checks"`
	CannotDetermine []string `json:"cannotDetermine"`

	Started         bool           `json:"started"`
	Reason          string         `json:"reason"` // of failed: one fixed word
	Platform        string         `json:"platform"`
	Steps           map[string]int `json:"signInSteps"`
	Methods         []string       `json:"methodsOffered"`
	SignInErrors    map[string]int `json:"signInErrors"`
	ApprovalOffered bool           `json:"approvalOffered"`
	Approved        bool           `json:"approvalUsed"`
	WaysShown       bool           `json:"theWaysWereListed"`
	OtherWay        bool           `json:"aCodeScreenOfferedAnotherWay"`
	SignIns         int            `json:"signInsWithAPassword"`
	CodeUsed        bool           `json:"codeUsed"` // an authentication app, SMS, WhatsApp or backup code
	OtherCode       bool           `json:"otherCodeUsed"`
	SignInTried     bool           `json:"passwordGivenToFacebook"`
	AccountSaid     bool           `json:"ownerConfirmedTheAccountAndTheRisk"`
	SecondSignIn    Outcome        `json:"secondSignIn"` // for the way to confirm the first one did not use
	Connected       bool           `json:"connected"`

	PINAsked      bool `json:"pinAsked"`
	PINAccepted   bool `json:"pinAccepted"`
	PINTries      int  `json:"pinTries"`
	Chats         int  `json:"historyChats"`
	ChatsRead     int  `json:"historyChatsRead"`
	Pages         int  `json:"historyPages"`
	HistoryItems  int  `json:"historyMessages"`
	HistoryDays   int  `json:"historyOldestDays"`
	HistoryVoices int  `json:"historyVoiceMessages"`
	HistoryBad    int  `json:"historyUndecryptable"`
	// Undecryptable messages Facebook sent in the whole run, delivered or not.
	BadSent int `json:"undecryptableSentByFacebook"`
	// Frozen when the import ended: what the backup itself gave, and nothing that came another way.
	ImportDone     bool `json:"importReadEveryChat"`
	ImportPages    int  `json:"importBackupPages"`
	ImportReadable int  `json:"importReadableMessages"`
	ImportBad      int  `json:"importUnreadableMessages"`
	BackupBad      int  `json:"backupUnreadableMessagesInAll"`

	LiveItems     int `json:"liveMessages"`
	Duplicates    int `json:"duplicates"`
	Undecryptable int `json:"liveUndecryptable"`

	HistoryRepeats int            `json:"historyMessagesAlsoDelivered"`
	NeedsPerson    map[string]int `json:"stoppedByFacebook"`
	Deaths         int            `json:"connectorEndedByItself"`
	Reconnects     int            `json:"reconnectsTheConnectorAskedFor"`
	Refused        int            `json:"encryptedConnectionRefusedTheDevice"` // 401, 415, 418
	NotCounted     int            `json:"restartsNotCounted"`                  // it asked for another connection after the start
	SleptSeconds   int            `json:"macAsleepSeconds"`
	Challenges     int            `json:"checksAfterConnecting"`
	HasPlain       Answer         `json:"unencryptedChatExists"`

	Kills           int `json:"restoresAfterSIGKILL"`
	KillsConnected  int `json:"restoresAfterSIGKILLConnected"`
	Terms           int `json:"restoresAfterSIGTERM"`
	TermsConnected  int `json:"restoresAfterSIGTERMConnected"`
	OtherUser       int `json:"restoresAsAnotherUser"`
	NewSignIns      int `json:"restoresAskingForASignIn"`
	RestoreMessages int `json:"messagesDuringRestores"`
	RestoreBad      int `json:"undecryptableDuringRestores"`

	// What the owner says he sent during the restarts, against what arrived, in each kind of chat.
	RestoreSentEncrypted int `json:"sentDuringRestoresEncrypted"`
	RestoreGotEncrypted  int `json:"arrivedDuringRestoresEncrypted"`
	RestoreSentPlain     int `json:"sentDuringRestoresUnencrypted"`
	RestoreGotPlain      int `json:"arrivedDuringRestoresUnencrypted"`
	RestoreAsHistory     int `json:"arrivedDuringRestoresAsHistory"`
	RestoreTwice         int `json:"arrivedDuringRestoresMoreThanOnce"`
	RestoreOdd           int `json:"arrivedDuringRestoresInTheWrongChat"`
	// Numbers that did not come and that the other account does not show as sent, in each kind of chat, and those mistyped.
	NeverSent [2]int `json:"numbersNeverSent"`
	Slips     int    `json:"numbersMistyped"`
	// Stretches between two stops in which no number came, in encrypted and in unencrypted chats.
	EmptyWindows [2]int `json:"stretchesWithoutAMessage"`
	TermForced   int    `json:"sigtermNotObeyed"`

	// Extra stops a few seconds after a start, while what was sent meanwhile comes in Meta's sync answers.
	SyncStops     int `json:"stopsDuringTheSync"`
	SyncConnected int `json:"stopsDuringTheSyncConnectedAgain"`
	SyncWhileDown int `json:"messagesSentWhileDownThatArrived"`
	SyncEmpty     int `json:"stopsWithoutAMessageSentWhileDown"`

	// The long stretch with the connector off: 30 numbered texts, then 60 and 120 when the load brought all of them.
	Stretches []Stretch `json:"textsSentWhileOff"`

	// Reading on: a page of the archive, and a further one of the inbox.
	Archive   provider.Reading `json:"archivePage"`
	InboxPage provider.Reading `json:"furtherInboxPage"`
	Archived  Answer           `json:"ownerArchivedAChat"`
	ReadOn    Outcome          `json:"pagesAskedFor"`

	// What only Meta can answer (T65 C2): a message the connector did not acknowledge, because its vault
	// refused it, and whether and when Meta sends it again: by itself, and after the process was killed meanwhile.
	RefusedEncrypted Resend `json:"refusedThenSentAgainEncrypted"`
	RefusedPlain     Resend `json:"refusedThenSentAgainUnencrypted"`
	KilledEncrypted  Resend `json:"refusedAndKilledThenSentAgainEncrypted"`
	KilledPlain      Resend `json:"refusedAndKilledThenSentAgainUnencrypted"`

	// The connector's own counts (the operator's heartbeat): the most it reported, and at the end.
	MostSetAside int  `json:"mostSetAside"`
	MostWaiting  int  `json:"mostWaitingForTheirChat"`
	LostTotal    int  `json:"lostInTheLibrary"`
	EverFull     bool `json:"everAtTheBound"`
	EndSetAside  int  `json:"setAsideAtTheEnd"`
	EndWaiting   int  `json:"waitingAtTheEnd"`
	Heartbeats   int  `json:"heartbeats"`
	EndCounted   bool `json:"countsToldAfterTheLastMessage"`
	Undelivered  int  `json:"undeliveredAtTheSignOut"`
	NotRunning   bool `json:"connectorWasOffAtTheSignOut"`

	VoiceIn  Voice `json:"voiceFromCustomer"`
	VoiceOut Voice `json:"voiceFromAdvocatesPhone"`

	Sends        []Send    `json:"textsSent"`
	Unsend       [2]Change `json:"unsend"` // of a received message: encrypted, unencrypted; so are the next ones
	UnsendSent   [2]Change `json:"unsendOfASentMessage"`
	Edit         [2]Change `json:"edit"`
	DeleteForYou [2]Delete `json:"deleteForYou"`
	// After the restarts a message came on the encrypted and on the unencrypted connection: deletes and unsends are judged then.
	Later         [2]Outcome `json:"aMessageAfterTheRestarts"`
	LaterPush     bool       `json:"somethingWasPushedAfterTheRestarts"`
	OnceOpen      Answer     `json:"encryptedChatWasOnceUnencrypted"`
	Disappearing  Change     `json:"disappearing"`
	ExpiryHours   int        `json:"disappearingHours"`
	ViewOnce      Change     `json:"viewOnce"`
	ViewOnceSaved int        `json:"viewOnceFilesStored"`

	SameIDs SameIDs `json:"idsPushedAndInTheBackup"`

	ReadsRequests   bool      `json:"thisBuildReadsMessageRequests"`
	Requests        []Request `json:"messageRequests"`
	RequestRows     int       `json:"messageRequestRowsHeld"`
	RequestsDropped int       `json:"requestsDropped"`

	Owner OwnerSaw `json:"ownerSaw"`

	Idle      Load `json:"idle"`
	Importing Load `json:"importing"`

	Log map[string]int `json:"connectorLogCounts"`

	SignOutAsked     bool `json:"signOutDone"`
	SignOutConfirmed bool `json:"signOutConfirmedByFacebook"`
	FolderDeleted    bool `json:"folderDeleted"`
}

// Resend is whether one message arrived after it was refused, and how long after the refusal ended.
type Resend struct {
	Outcome Outcome `json:"outcome"`
	Seconds int     `json:"seconds"`
	Refused int     `json:"refusals"` // commits of it that were refused; with none nothing was proven
	Unread  int     `json:"refusalsOfATextThatCouldNotBeRead"`
	Taken   int     `json:"committed"`
	Early   bool    `json:"arrivedBeforeTheRefusalEnded"`
	Late    bool    `json:"theOwnerTookTooLong"`
	Times   int     `json:"arrivedTimes"`
	Again   bool    `json:"sentAgainByFacebook"` // false: it came from the backup only
	// It came on a connection that was opened after the refusal: of the encrypted socket, or a full one.
	NewConn bool `json:"onANewConnection"`
	// Of an unencrypted chat: sent_again, recovered_by_load or missing.
	Way string `json:"cameBackBy"`
	Bad int    `json:"undecryptableOnTheWay"`
}

// Stretch is one batch of numbered texts that were sent while the connector was off.
type Stretch struct {
	Outcome   Outcome `json:"outcome"`
	Sent      int     `json:"sent"`
	Arrived   int     `json:"arrived"`
	ByLoad    int     `json:"byTheInboxLoad"`
	ByPush    int     `json:"bySyncAnswersAndPushes"`
	ByGap     int     `json:"fetchedForTheGap"`
	Late      int     `json:"sentAfterItWasOnAgain"`
	NeverSent int     `json:"neverSent"`
}

// Change is one thing the owner did to a message, and whether the connector passed it on. Reached says that the message itself came first.
type Change struct {
	Outcome Outcome `json:"outcome"`
	Reached bool    `json:"messageArrived"`
}

// Delete is "delete for you" on the tested account's phone. Control is a message sent after it: only once that one came is "not seen" worth anything.
type Delete struct {
	Received Outcome `json:"ofAReceivedMessage"` // seen: it reached the connector as an unsend
	Sent     Outcome `json:"ofASentMessage"`
	Control  Outcome `json:"aLaterMessageArrived"`
	// After the deletion, on the connections that were open when the message was deleted: something came on Lightspeed's own
	// push stream, where Facebook tells of deletes, and a message on the encrypted connection.
	Pushed bool `json:"somethingWasPushedOnTheSameConnection"`
	Secret bool `json:"aMessageCameOnTheSameEncryptedConnection"`
}

// SameIDs counts messages that were both pushed and read from the backup, under one id or not.
type SameIDs struct {
	Rereads         int     `json:"backupReadAgain"`
	Received        int     `json:"receivedSameID"`
	Sent            int     `json:"sentSameID"`
	ReceivedDiffers int     `json:"receivedOtherID"`
	SentDiffers     int     `json:"sentOtherID"`
	OtherThread     int     `json:"sameIDInAnotherThread"`
	SentFromHere    Outcome `json:"textSentFromHereIsInTheBackup"`
}

// Request is one message request.
type Request struct {
	Outcome   Outcome  `json:"outcome"` // whether its message arrived after it was accepted
	Kind      string   `json:"kind"`    // encrypted, unencrypted, unknown
	Before    bool     `json:"reachedTheBackendBeforeAcceptance"`
	Straight  bool     `json:"cameStraightIntoTheInbox"` // so it was no request
	AsHistory bool     `json:"arrivedAsHistory"`
	Seconds   int      `json:"secondsAfterAcceptance"`
	Late      bool     `json:"arrivedOnlyAfterANewConnection"`
	SeenAs    []string `json:"seenBeforeAcceptance"`
	ThenAs    []string `json:"seenAfterAcceptance"`
	Held      int      `json:"rowsHeldBeforeAcceptance"`
	Delivered Answer   `json:"senderSawDeliveredBeforeAcceptance"`
}

// Watch is one time the owner looked at his other account, and its control: a text that came live afterwards, and the
// tested account's phone with the chat open and somebody typing, as the other account shows it.
type Watch struct {
	When      string `json:"when"`   // at_rest, after_the_sends, after_the_restarts
	Closed    Answer `json:"closed"` // the tested account was closed on every device until then
	Seen      Answer `json:"seenMark"`
	Typing    Answer `json:"typing"`
	Active    Answer `json:"shownAsActive"`
	Live      bool   `json:"aTextCameLiveAfterwards"`
	SawActive Answer `json:"controlShownAsActive"`
	SawSeen   Answer `json:"controlSeenMark"`
	SawTyping Answer `json:"controlTyping"`
}

// control says whether the second account was seen to show all three when they are there.
func (w Watch) control() bool { return w.SawActive == Yes && w.SawSeen == Yes && w.SawTyping == Yes }

// OwnerSaw is what the owner saw on the second account, and on Facebook.
type OwnerSaw struct {
	Watched     []Watch `json:"watched"`
	ActiveAfter Answer  `json:"shownAsActiveAfterSignOut"`
	Listed      string  `json:"signInListed"`                   // where_ms69_says, elsewhere, not_found, not_asked
	ToldBy      string  `json:"signInToldFromTheOwnersPhoneBy"` // name, device, place, time, nothing, not_asked
}

// Send is one text sent by the owner pressing Enter.
type Send struct {
	State   string  `json:"state"`         // accepted, failed, unknown
	Final   bool    `json:"finalIDAtOnce"` // no other id replaced the one the send answered
	Plain   bool    `json:"unencrypted"`
	Arrived Outcome `json:"arrived"`
	// Mapped: unsending it on the phone named the id Just Bloom holds for it.
	Mapped Outcome `json:"idMapped"`
}

var words = map[string]bool{"audio/mp4": true, "audio/aac": true, "audio/mpeg": true, "audio/ogg": true, "waiting_password": true, "waiting_captcha": true, "waiting_choice": true, "waiting_code": true, "waiting_approval": true, "connected_pin": true, "messenger_lite_ios": true}

// JSON writes the report. A string that is not on a list is replaced by "other".
func (r *Report) JSON() []byte {
	r.judge()
	raw, _ := json.Marshal(r)
	var tree any
	_ = json.Unmarshal(raw, &tree)
	m, _ := safe(tree).(map[string]any)
	ended, result := m["ended"], m["result"]
	delete(m, "ended")
	delete(m, "result")
	out, _ := json.MarshalIndent(m, "", "  ")
	// The rest is in the order of its names; how it ended and the result come first.
	head := fmt.Sprintf("{\n  \"ended\": %q,\n  \"result\": %q,", ended, result)
	return append(append([]byte(head), out[1:]...), '\n')
}

// allowed is every word a report may hold as a value or as a counted name.
var allowed = func() map[string]bool {
	m := map[string]bool{"": true, "other": true}
	for _, list := range []string{
		"not_run seen not_seen skipped accepted failed unknown finished interrupted signin_failed wrong_account stopped_by_facebook could_not_connect connector_died stopped_by_owner",
		"connect_failed at_rest after_the_sends after_the_restarts keyboard folder port connector_start connector_silent vault crash",
		"pass fail not_observed incomplete pass_with_exceptions sent_again recovered_by_load missing where_ms69_says elsewhere not_found name device place time nothing yes no unsure not_asked encrypted unencrypted",
		"row_in row_req row_q row_aside row_text",
		"mp4 ogg adts mp3 webm wav aac opus vorbis amr alac none",
		"app sms whatsapp approve backup starting ready signed_out check_needed blocked closed",
		"wrong_password wrong_code wrong_captcha check_unsupported wrong_username phone_number not_approved loop method_unsupported rate_limited unreachable too_many expired wrong_pin pin_stopped invalid wrong_step",
		"started session_opened session_restored session_closed set_aside set_aside_full redelivered intake_full lost signin_step signin_refused signin_closed needs_person commit commit_failed restore_failed reconnect delivery_refused delivery_retry history_page history_wait pin_step voice_unavailable voice_refused send send_unknown sign_out library_log shutdown error",
	} {
		for _, w := range strings.Fields(list) {
			m[w] = true
		}
	}
	for w := range words {
		m[w] = true
	}
	for _, kind := range []string{"push", "page", "backup"} {
		for _, folder := range []string{"inbox", "archive", "requests", "spam", "other", "unknown"} {
			m[kind+"_"+folder] = true
		}
	}
	return m
}()

func word(s string) string {
	if allowed[s] {
		return s
	}
	return "other"
}

func safe(v any) any {
	switch t := v.(type) {
	case string:
		return word(t)
	case []any:
		for i := range t {
			t[i] = safe(t[i])
		}
	case map[string]any:
		for k := range t {
			t[k] = safe(t[k])
		}
	}
	return v
}

// count adds one to a counter whose name must be on the list.
func count(m map[string]int, name string) { m[word(name)]++ }

// sniff reads a recording's container and codec from its bytes.
func sniff(b []byte) (container, codec string) {
	has := func(s string) bool { return strings.Contains(string(b[:min(len(b), 1<<20)]), s) }
	switch {
	case len(b) >= 12 && string(b[4:8]) == "ftyp":
		switch {
		case has("mp4a"):
			return "mp4", "aac"
		case has("Opus"):
			return "mp4", "opus"
		case has("alac"):
			return "mp4", "alac"
		case has("samr"):
			return "mp4", "amr"
		}
		return "mp4", "unknown"
	case strings.HasPrefix(string(b), "OggS"):
		switch {
		case has("OpusHead"):
			return "ogg", "opus"
		case has("vorbis"):
			return "ogg", "vorbis"
		}
		return "ogg", "unknown"
	case len(b) > 2 && b[0] == 0xff && b[1]&0xf6 == 0xf0:
		return "adts", "aac"
	case strings.HasPrefix(string(b), "ID3"), len(b) > 2 && b[0] == 0xff && b[1]&0xe0 == 0xe0:
		return "mp3", "none"
	case strings.HasPrefix(string(b), "\x1aE\xdf\xa3"):
		return "webm", "unknown"
	case strings.HasPrefix(string(b), "RIFF"):
		return "wav", "none"
	}
	return "unknown", "unknown"
}
