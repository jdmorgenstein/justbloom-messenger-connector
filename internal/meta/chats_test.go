package meta

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waConsumerApplication"
	"go.mau.fi/whatsmeow/proto/waMediaTransport"
	"go.mau.fi/whatsmeow/proto/waMsgApplication"
	watypes "go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	"google.golang.org/protobuf/proto"

	"go.mau.fi/mautrix-meta/pkg/messagix/securehistory"
	"go.mau.fi/mautrix-meta/pkg/messagix/socket"
	"go.mau.fi/mautrix-meta/pkg/messagix/table"

	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/filter"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/normalize"
	"github.com/jdmorgenstein/justbloom-messenger-connector/internal/provider"
)

func refBytes(id string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimPrefix(id, "wa:"))
}

func inbox(kind table.ThreadType, folder string, gender table.Gender, page int64) *table.LSTable {
	return &table.LSTable{
		LSDeleteThenInsertContact: []*table.LSDeleteThenInsertContact{{Id: 200000000000001, Name: "Carla", Gender: gender, PageType: page}},
		LSDeleteThenInsertThread:  []*table.LSDeleteThenInsertThread{{ThreadKey: 200000000000001, ThreadType: kind, FolderName: folder}},
	}
}

// Criterion 13 on the library's own rows: what the table says decides what the filter keeps.
func TestOnlyDirectChatsWithPeopleAreKept(t *testing.T) {
	for _, c := range []struct {
		name string
		tbl  *table.LSTable
		keep bool
	}{
		{"one to one", inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0), true},
		{"encrypted", inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "inbox", table.UNKNOWN_SINGULAR, 0), true},
		{"archived", inbox(table.ONE_TO_ONE, "archived", table.MALE_SINGULAR, 0), true},
		{"request", inbox(table.ONE_TO_ONE, "pending", table.MALE_SINGULAR, 0), false},
		{"spam", inbox(table.ONE_TO_ONE, "spam", table.MALE_SINGULAR, 0), false},
		{"a folder nobody knows", inbox(table.ONE_TO_ONE, "page_background", table.MALE_SINGULAR, 0), false},
		{"no folder", inbox(table.ONE_TO_ONE, "", table.MALE_SINGULAR, 0), false},
		{"group", inbox(table.GROUP_THREAD, "inbox", table.MALE_SINGULAR, 0), false},
		{"encrypted group", inbox(table.ENCRYPTED_OVER_WA_GROUP, "inbox", table.MALE_SINGULAR, 0), false},
		{"marketplace", inbox(table.MARKETPLACE, "inbox", table.MALE_SINGULAR, 0), false},
		{"sms", inbox(table.CARRIER_MESSAGING_ONE_TO_ONE, "inbox", table.MALE_SINGULAR, 0), false},
		{"Meta AI", inbox(table.AI_BOT, "inbox", table.MALE_SINGULAR, 0), false},
		{"a page by type", inbox(table.ONE_TO_ONE, "inbox", table.NEUTER_SINGULAR, 3), false},
		{"not a person", inbox(table.ONE_TO_ONE, "inbox", table.NOT_A_PERSON, 0), false},
	} {
		p, v := testProvider(t)
		got := collect(t, p, true)
		c.tbl.LSInsertMessage = []*table.LSInsertMessage{lsMessage("mid.1", 200000000000001, 1000, "first")}
		if !p.take(context.Background(), c.tbl) {
			t.Fatal(c.name)
		}
		th, _ := p.threadOf(peer)
		kept := 0
		for _, row := range v.rows {
			kept += strings.Count(string(row), "first")
		}
		if filter.Keep(th, me) != c.keep || kept != map[bool]int{true: 1}[c.keep] || len(got()) != 0 {
			t.Fatalf("%s: %+v, %d kept", c.name, th, kept)
		}
	}
}

func lsMessage(id string, sender, ts int64, text string) *table.LSInsertMessage {
	return &table.LSInsertMessage{ThreadKey: 200000000000001, MessageId: id, SenderId: sender, TimestampMs: ts, Text: text}
}

var loops sync.Map // providers whose intake loop runs

// run takes a table and lets the intake loop hand everything over.
func run(t *testing.T, p *Provider, tbl *table.LSTable) {
	t.Helper()
	p.handleMeta(context.Background(), tbl)
	if _, running := loops.LoadOrStore(p, true); !running {
		go p.intakeLoop(p.alive())
	}
	for i := 0; i < 400; i++ {
		p.mu.Lock()
		waiting := 0
		for _, h := range p.intake {
			if _, ok := p.judged(h.row); ok {
				waiting++
			}
		}
		p.mu.Unlock()
		if waiting == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the intake was not handed over")
}

// A message whose thread or contact is not known yet waits; nothing is judged blind.
func TestAMessageWaitsForItsThreadAndContact(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	run(t, p, &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{lsMessage("mid.1", 200000000000001, 1000, "early")}})
	if len(got()) != 0 || p.Waiting().Count != 1 {
		t.Fatalf("%+v", got())
	}
	run(t, p, inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	var texts []string
	for _, e := range got() {
		if e.Kind == provider.EventMessage {
			texts = append(texts, e.Message.Content.Text)
		}
	}
	if len(texts) != 1 || texts[0] != "early" || p.Waiting().Count != 0 {
		t.Fatalf("%v", texts)
	}
}

func TestLightspeedKindsEditsAndUnsends(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	run(t, p, inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	tbl := &table.LSTable{}
	kinds := map[string]struct {
		t    table.AttachmentType
		want provider.ContentKind
		once bool
	}{"i": {table.AttachmentTypeImage, provider.ContentPhoto, false}, "g": {table.AttachmentTypeAnimatedImage, provider.ContentGIF, false}, "v": {table.AttachmentTypeVideo, provider.ContentVideo, false}, "a": {table.AttachmentTypeAudio, provider.ContentVoice, false}, "f": {table.AttachmentTypeFile, provider.ContentFile, false}, "ei": {table.AttachmentTypeEphemeralImage, provider.ContentPhoto, true}, "ev": {table.AttachmentTypeEphemeralVideo, provider.ContentVideo, true}, "x": {table.AttachmentTypeXMA, provider.ContentSharedPost, false}}
	for id, k := range kinds {
		tbl.LSInsertMessage = append(tbl.LSInsertMessage, lsMessage("mid."+id, 200000000000001, 1000, ""))
		tbl.LSInsertBlobAttachment = append(tbl.LSInsertBlobAttachment, &table.LSInsertBlobAttachment{MessageId: "mid." + id, ThreadKey: 200000000000001, AttachmentType: k.t, PlayableUrl: "https://cdn.fbsbx.com/x", AttachmentMimeType: "audio/mp4", Filesize: 10})
	}
	admin := lsMessage("mid.admin", 1, 1000, "changed the theme")
	admin.IsAdminMessage = true
	timed := lsMessage("mid.timed", 200000000000001, 1000, "soon gone")
	timed.EphemeralDurationInSec = 60
	tbl.LSInsertMessage = append(tbl.LSInsertMessage, admin, timed, lsMessage("mid.t", 100000000000001, 1000, "mine"))
	run(t, p, tbl)
	run(t, p, &table.LSTable{LSEditMessage: []*table.LSEditMessage{{MessageID: "mid.t", Text: "edited"}}, LSDeleteMessage: []*table.LSDeleteMessage{{ThreadKey: 200000000000001, MessageId: "mid.i"}}, LSDeleteThenInsertMessage: []*table.LSDeleteThenInsertMessage{{ThreadKey: 200000000000001, MessageId: "mid.v", IsUnsent: true}}})
	msgs, unsent, edited := map[string]provider.Message{}, 0, ""
	for _, e := range got() {
		switch e.Kind {
		case provider.EventMessage:
			msgs[e.Message.ID] = *e.Message
		case provider.EventUnsend:
			unsent++
		case provider.EventEdit:
			edited = e.Edit.ThreadID + "/" + e.Edit.Text
		}
	}
	for id, k := range kinds {
		if m := msgs["mid."+id]; m.Content.Kind != k.want || m.ViewOnce != k.once {
			t.Fatalf("%s: %+v", id, m)
		}
	}
	if msgs["mid.admin"].Content.Kind != provider.ContentAdmin || msgs["mid.timed"].Timer != time.Minute || !msgs["mid.t"].FromSelf || unsent != 2 || edited != peer+"/edited" {
		t.Fatalf("%+v %d %s", msgs["mid.timed"], unsent, edited)
	}
}

// T65 C4: what Meta pushes at connect is history, except what is newer than the thread's cursor, which was missed.
func TestWhatWasMissedWhileAwayIsLive(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	p.Resume(map[string]time.Time{peer: time.UnixMilli(5000)})
	tasks := &fakeTasks{answer: func(socket.Task) (*table.LSTable, error) { return nil, nil }}
	p.tasks = tasks
	tbl := inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0)
	tbl.LSInsertNewMessageRange = []*table.LSInsertNewMessageRange{{ThreadKey: 200000000000001, MinTimestampMs: 5500, MinMessageId: "mid.b", HasMoreBefore: true}}
	for id, ts := range map[string]int64{"mid.a": 4000, "mid.b": 5500, "mid.c": 6000} {
		tbl.LSUpsertMessage = append(tbl.LSUpsertMessage, &table.LSUpsertMessage{ThreadKey: 200000000000001, MessageId: id, SenderId: 200000000000001, TimestampMs: ts, Text: id})
	}
	run(t, p, tbl)
	live, old := 0, 0
	for _, e := range got() {
		if e.Kind == provider.EventMessage {
			live++
		} else if e.Kind == provider.EventHistoryPage {
			old += len(e.Page.Messages)
		}
	}
	if live != 2 || old != 1 {
		t.Fatalf("live %d, history %d", live, old)
	}
	go p.gapLoop(p.alive())
	for i := 0; i < 100; i++ {
		tasks.mu.Lock()
		n := len(tasks.got)
		tasks.mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tasks.mu.Lock()
	defer tasks.mu.Unlock()
	if f, ok := tasks.got[0].(*socket.FetchMessagesTask); !ok || f.ReferenceMessageId != "mid.b" || f.ReferenceTimestampMs != 5500 {
		t.Fatalf("the gap behind the pushed page was not asked for: %+v", tasks.got)
	}
}

// ---------------------------------------------------------------- sending (edge cases 9.5, criterion 19)

func lightspeedThread(p *Provider, encrypted bool) {
	p.threads[peer] = provider.Thread{ID: peer, Type: provider.ThreadOneToOne, Folder: provider.FolderInbox, PeerID: peer, PeerKind: provider.PeerPerson, Encrypted: encrypted}
}

func TestALightspeedSendIsOneMessageTaskAndItsIDIsReplaced(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	lightspeedThread(p, false)
	tasks := &fakeTasks{}
	tasks.answer = func(x socket.Task) (*table.LSTable, error) {
		m := x.(*socket.SendMessageTask)
		return &table.LSTable{LSReplaceOptimsiticMessage: []*table.LSReplaceOptimsiticMessage{{OfflineThreadingId: "1", MessageId: "mid.$other"}, {OfflineThreadingId: strconv.FormatInt(m.Otid, 10), MessageId: "mid.$final"}}}, nil
	}
	p.tasks = tasks
	res, err := p.Send(context.Background(), peer, "On its way")
	if err != nil || res.Final || res.ThreadID != peer {
		t.Fatalf("%+v %v", res, err)
	}
	if len(tasks.got) != 1 {
		t.Fatalf("%d tasks: a read receipt, typing or presence task went along", len(tasks.got))
	}
	m, ok := tasks.got[0].(*socket.SendMessageTask)
	if !ok || m.Text != "On its way" || m.ThreadId != 200000000000001 || strconv.FormatInt(m.Otid, 10) != res.MessageID || m.SyncGroup != 1 || m.SendType != table.TEXT || m.Source != table.MESSENGER_INBOX_IN_THREAD {
		t.Fatalf("%+v", tasks.got[0])
	}
	if _, queue := m.Create(); m.GetLabel() != socket.TaskLabels["SendMessageTask"] || queue != peer {
		t.Fatal("not the message task")
	}
	for i := 0; i < 100 && len(got()) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	ev := got()
	if len(ev) != 1 || ev[0].Kind != provider.EventSent || *ev[0].Send != (provider.SendUpdate{ThreadID: peer, PendingID: res.MessageID, FinalID: "mid.$final"}) {
		t.Fatalf("%+v", ev)
	}
	// The same send coming back through the inbox names both ids too, for a connector that restarted in between.
	run(t, p, inbox(table.ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	echo := lsMessage("mid.$final", 100000000000001, 1000, "On its way")
	echo.OfflineThreadingId = res.MessageID
	run(t, p, &table.LSTable{LSInsertMessage: []*table.LSInsertMessage{echo}})
	ev = got()[1:]
	if ev[0].Kind != provider.EventThread {
		t.Fatalf("%+v", ev)
	}
	ev = ev[1:]
	if len(ev) != 2 || ev[0].Kind != provider.EventSent || ev[0].Send.FinalID != "mid.$final" || ev[1].Kind != provider.EventMessage || !ev[1].Message.FromSelf {
		t.Fatalf("%+v", ev)
	}
}

func TestLightspeedSendFailures(t *testing.T) {
	for name, c := range map[string]struct {
		answer   func(socket.Task) (*table.LSTable, error)
		notYet   error
		rejected bool
		tasks    int
	}{
		"refused": {func(x socket.Task) (*table.LSTable, error) {
			return &table.LSTable{LSMarkOptimisticMessageFailed: []*table.LSMarkOptimisticMessageFailed{{OTID: strconv.FormatInt(x.(*socket.SendMessageTask).Otid, 10), Message: "Meta's own words"}}}, nil
		}, nil, true, 1},
		"task failed": {func(x socket.Task) (*table.LSTable, error) {
			return &table.LSTable{LSHandleFailedTask: []*table.LSHandleFailedTask{{OTID: strconv.FormatInt(x.(*socket.SendMessageTask).Otid, 10)}}}, nil
		}, nil, true, 1},
		"no confirmation": {func(socket.Task) (*table.LSTable, error) { return &table.LSTable{}, nil }, nil, false, 1},
		"dropped":         {func(socket.Task) (*table.LSTable, error) { return nil, errors.New("reset") }, nil, false, 1},
		"not connected":   {nil, errors.New("timeout"), true, 0},
	} {
		p, _ := testProvider(t)
		collect(t, p, true)
		lightspeedThread(p, false)
		tasks := &fakeTasks{answer: c.answer, notYet: c.notYet}
		p.tasks = tasks
		_, err := p.Send(context.Background(), peer, "x")
		if err == nil || errors.Is(err, provider.ErrRejected) != c.rejected || len(tasks.got) != c.tasks {
			t.Fatalf("%s: %v, %d tasks", name, err, len(tasks.got))
		}
		if strings.Contains(err.Error(), "Meta's own words") {
			t.Fatal("Meta's text travelled on")
		}
	}
	p, _ := testProvider(t)
	if _, err := p.Send(context.Background(), "999", "x"); !errors.Is(err, provider.ErrRejected) {
		t.Fatal("a chat that does not exist was started")
	}
	lightspeedThread(p, true)
	tasks := &fakeTasks{}
	p.tasks = tasks
	if _, err := p.Send(context.Background(), peer, "x"); err == nil || len(tasks.got) != 0 {
		t.Fatal("an encrypted chat's reply went to the unencrypted thread")
	}
	lightspeedThread(p, false)
	p.threads[peer] = func(th provider.Thread) provider.Thread { th.Folder = provider.FolderRequests; return th }(p.threads[peer])
	tasks.answer = func(socket.Task) (*table.LSTable, error) { return &table.LSTable{}, nil }
	_, _ = p.Send(context.Background(), peer, "x")
	if tasks.got[0].(*socket.SendMessageTask).Source != table.MESSENGER_INBOX_IN_THREAD {
		t.Fatal("a send went out as a message request's (only a kept chat is replied to)")
	}
}

// ---------------------------------------------------------------- encrypted chats

func fb(id string, app *waConsumerApplication.ConsumerApplication) *events.FBMessage {
	return &events.FBMessage{Info: watypes.MessageInfo{MessageSource: watypes.MessageSource{Chat: watypes.NewJID(peer, watypes.MessengerServer), Sender: watypes.NewJID(peer, watypes.MessengerServer)}, ID: id, Timestamp: time.UnixMilli(1000)}, Message: app}
}

// Edge cases 6.2: the handler succeeds, and so Meta gets its receipt, only when the session says the item is committed.
func TestTheEncryptedHandlerSucceedsOnlyAfterTheCommit(t *testing.T) {
	for _, committed := range []bool{true, false} {
		p, _ := testProvider(t)
		lightspeedThread(p, true)
		collect(t, p, committed)
		for name, ev := range map[string]any{"message": fb("1", text("hi")), "edit": fb("2", edit("1", "new")), "unsend": fb("3", revoke("1")), "undecryptable": &events.UndecryptableMessage{Info: fb("4", nil).Info}} {
			if p.handleE2EE(ev) != committed {
				t.Fatalf("%s: committed %v", name, committed)
			}
		}
	}
	// A session that is gone never succeeds.
	p, _ := testProvider(t)
	lightspeedThread(p, true)
	done := make(chan bool)
	go func() { done <- p.handleE2EE(fb("1", text("hi"))) }()
	time.Sleep(20 * time.Millisecond)
	p.end()
	if <-done {
		t.Fatal("success with nobody there to commit")
	}
}

func TestEncryptedChatsAreJudgedByTheirInboxRow(t *testing.T) {
	p, v := testProvider(t)
	got := collect(t, p, true)
	if !p.handleE2EE(fb("1", text("hi"))) || len(got()) != 0 || p.Waiting().Count != 1 {
		t.Fatal("a chat with no inbox row must wait in the vault, not be imported blind")
	}
	v.fail = true
	if p.handleE2EE(fb("9", text("hi"))) {
		t.Fatal("acknowledged although it is in no vault")
	}
	v.fail = false
	group := fb("2", text("hi"))
	group.Info.IsGroup = true
	if !p.handleE2EE(group) || p.Waiting().Count != 1 {
		t.Fatal("a group must be dropped and acknowledged")
	}
	// Once the row is there, the one that waited goes first and the next behind it.
	if !p.handleE2EE(fb("3", text("second"))) {
		t.Fatal("refused")
	}
	run(t, p, inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, "inbox", table.FEMALE_SINGULAR, 0))
	if !p.handleE2EE(fb("4", text("third"))) {
		t.Fatal("refused")
	}
	var order []string
	for _, e := range got() {
		if e.Kind == provider.EventMessage {
			order = append(order, e.Message.ID)
		}
	}
	if strings.Join(order, ",") != "1,3,4" {
		t.Fatalf("%v", order)
	}
}

func TestEncryptedKinds(t *testing.T) {
	p, _ := testProvider(t)
	timed := fb("1", text("soon gone"))
	timed.FBApplication = &waMsgApplication.MessageApplication{Metadata: &waMsgApplication.MessageApplication_Metadata{Ephemeral: &waMsgApplication.MessageApplication_Metadata_ChatEphemeralSetting{ChatEphemeralSetting: &waMsgApplication.MessageApplication_EphemeralSetting{EphemeralExpiration: proto.Uint32(86400)}}}}
	if ev, keep := p.fbEvent(timed, peer); !keep || ev.Message.Timer != 24*time.Hour {
		t.Fatalf("%+v", ev)
	}
	ev, _ := p.fbEvent(fb("2", voiceMessage(t, "o", "/p", "audio/ogg; codecs=opus")), peer)
	if ev.Message.Content.Kind != provider.ContentVoice || ev.Message.Content.Media.MIME != "audio/ogg; codecs=opus" {
		t.Fatalf("%+v", ev.Message)
	}
	once := content(&waConsumerApplication.ConsumerApplication_Content{Content: &waConsumerApplication.ConsumerApplication_Content_ViewOnceMessage{ViewOnceMessage: &waConsumerApplication.ConsumerApplication_ViewOnceMessage{ViewOnceContent: &waConsumerApplication.ConsumerApplication_ViewOnceMessage_VideoMessage{VideoMessage: &waConsumerApplication.ConsumerApplication_VideoMessage{}}}}})
	if ev, _ := p.fbEvent(fb("3", once), peer); !ev.Message.ViewOnce || ev.Message.Content.Kind != provider.ContentVideo || ev.Message.Content.Media != nil {
		t.Fatalf("%+v", ev.Message)
	}
	if _, keep := p.fbEvent(&events.FBMessage{Info: fb("4", nil).Info}, peer); keep {
		t.Fatal("a timer change stored something")
	}
}

// 6.3: one full reconnect, then a person.
func TestASecondEncryptedSignOutNeedsAPerson(t *testing.T) {
	p, _ := testProvider(t)
	got := collect(t, p, true)
	p.handleE2EE(&events.LoggedOut{})
	p.handleE2EE(&events.LoggedOut{})
	for i := 0; i < 100 && len(got()) < 2; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	kinds := map[provider.EventKind]int{}
	for _, e := range got() {
		kinds[e.Kind]++
	}
	if !reflect.DeepEqual(kinds, map[provider.EventKind]int{provider.EventReconnect: 1, provider.EventStopped: 1}) {
		t.Fatalf("%v", kinds)
	}
}

// Nothing outside Meta's media hosts is ever fetched, whatever a message names.
func TestOnlyMetasMediaHostsAreFetched(t *testing.T) {
	p, _ := testProvider(t)
	for _, u := range []string{"http://cdn.fbsbx.com/x", "https://fbsbx.com.evil.test/x", "https://127.0.0.1/x", "https://state.internal/sessions", "file:///etc/passwd", ""} {
		if _, _, err := p.Download(context.Background(), provider.MediaRef{ID: "ls:" + u}); !errors.Is(err, provider.ErrMediaUnavailable) {
			t.Fatalf("%q: %v", u, err)
		}
	}
}

// MS69: messagix has no remote sign-out, so Logout never claims one, and leaves nothing behind.
func TestLogoutIsNeverConfirmed(t *testing.T) {
	p, v := testProvider(t)
	if err := p.store.NewDevice().Save(context.Background()); err != nil {
		t.Fatal(err)
	}
	v.rows["l:login"] = []byte("x")
	ok, err := p.Logout(context.Background())
	if ok || err != nil || len(v.rows) != 0 {
		t.Fatalf("%v %v %d rows", ok, err, len(v.rows))
	}
	if _, err := p.SavedLogin(); err == nil {
		t.Fatal("the sign-in is still there")
	}
}

type fakeUploads struct {
	got []*securehistory.MinosSentMessage
}

func (f *fakeUploads) UploadSentMessage(_ context.Context, m *securehistory.MinosSentMessage) error {
	f.got = append(f.got, m)
	return errors.New("not retried")
}

// Edge cases 9.5: once a PIN was entered, and only then, a sent message goes into the encrypted backup, once.
func TestASentMessageIsUploadedToTheBackupOnlyAfterThePIN(t *testing.T) {
	p, _ := testProvider(t)
	if err := p.store.NewDevice().Save(context.Background()); err != nil {
		t.Fatal(err)
	}
	up := &fakeUploads{}
	p.uploads = up
	id := strconv.FormatInt(int64(1764400000000)<<22|5, 10)
	md := &waMsgApplication.MessageApplication_Metadata{FrankingKey: []byte("franking key")}
	p.uploadSent(peer, id, text("On its way"), md)
	if len(up.got) != 0 {
		t.Fatal("uploaded although no PIN was entered")
	}
	withDevice(p, &fakeArchive{}, epoch("e1", "7"))
	p.uploadSent(peer, id, text("On its way"), &waMsgApplication.MessageApplication_Metadata{})
	if len(up.got) != 0 {
		t.Fatal("uploaded with no franking key")
	}
	p.uploadSent(peer, id, text("On its way"), md)
	if len(up.got) != 1 {
		t.Fatalf("%d uploads", len(up.got))
	}
	m := up.got[0]
	mac := hmac.New(sha256.New, []byte("franking key"))
	mac.Write(m.TransportBytes)
	if m.BackupID != "backup" || m.SenderID != 100000000000001 || m.OtherUserID != 200000000000001 || m.MessageID != id || m.TimestampMS != 1764400000000 || m.DeletedID != "" || m.IdentityPriv == nil || !hmac.Equal(mac.Sum(nil), m.FrankingTag) {
		t.Fatalf("%+v", m)
	}
	// What was uploaded reads back as the message that was sent.
	var app waMsgApplication.MessageApplication
	if err := proto.Unmarshal(m.TransportBytes, &app); err != nil {
		t.Fatal(err)
	}
	back, err := whatsmeow.DecodeFBApplication(&app)
	if err != nil {
		t.Fatal(err)
	}
	if got := back.Message.(*waConsumerApplication.ConsumerApplication).GetPayload().GetContent().GetMessageText().GetText(); got != "On its way" {
		t.Fatalf("%q", got)
	}
}

// Edge cases 9.2: a shared contact and a poll keep their name in the stored line.
func TestContactsAndPollsKeepTheirNames(t *testing.T) {
	one := &waConsumerApplication.ConsumerApplication_ContactMessage{}
	if err := one.Set(&waMediaTransport.ContactTransport{Ancillary: &waMediaTransport.ContactTransport_Ancillary{DisplayName: proto.String("Dana Example")}}); err != nil {
		t.Fatal(err)
	}
	for want, c := range map[string]*waConsumerApplication.ConsumerApplication_Content{
		"[Shared contact: Dana Example]": {Content: &waConsumerApplication.ConsumerApplication_Content_ContactMessage{ContactMessage: one}},
		"[Shared contact: Two people]":   {Content: &waConsumerApplication.ConsumerApplication_Content_ContactsArrayMessage{ContactsArrayMessage: &waConsumerApplication.ConsumerApplication_ContactsArrayMessage{DisplayName: proto.String("Two people")}}},
		"[Poll: Which oil?]":             {Content: &waConsumerApplication.ConsumerApplication_Content_PollCreationMessage{PollCreationMessage: &waConsumerApplication.ConsumerApplication_PollCreationMessage{Name: proto.String("Which oil?")}}},
	} {
		got, _ := consumer(c)
		res, ok := normalize.Normalize(provider.Message{ThreadID: peer, ID: "1", SentAt: time.UnixMilli(1), Content: got}, provider.Thread{PeerID: peer})
		if !ok || res.Item.Body != want {
			t.Fatalf("%q, want %q", res.Item.Body, want)
		}
	}
}

// Criterion 13: a chat whose old unencrypted row says it moved to encryption is kept, whichever of
// its two rows comes first; the request forms of that folder stay requests, and the move alone changes nothing.
func TestAChatThatMovedToEncryptionIsKeptInEitherOrder(t *testing.T) {
	for _, c := range []struct {
		folder string
		want   provider.Folder
	}{
		{"e2ee_cutover", provider.FolderInbox},
		{"e2ee_cutover_archived", provider.FolderArchive},
		{"e2ee_cutover_pending", provider.FolderRequests},
		{"e2ee_cutover_other", provider.FolderRequests},
	} {
		// The encrypted chat's own row names the same folder in its plain form.
		plain := map[provider.Folder]string{provider.FolderInbox: "inbox", provider.FolderArchive: "archived", provider.FolderRequests: "pending"}[c.want]
		encrypted := inbox(table.ENCRYPTED_OVER_WA_ONE_TO_ONE, plain, table.FEMALE_SINGULAR, 0)
		old := inbox(table.ONE_TO_ONE, c.folder, table.FEMALE_SINGULAR, 0)
		for _, order := range [][]*table.LSTable{{encrypted, old}, {old, encrypted}} {
			p, _ := testProvider(t)
			got := collect(t, p, true)
			if !p.handleE2EE(fb("1", text("waited"))) {
				t.Fatal("refused")
			}
			for _, tbl := range order {
				run(t, p, tbl)
			}
			run(t, p, &table.LSTable{LSMoveThreadToE2EECutoverFolder: []*table.LSMoveThreadToE2EECutoverFolder{{ThreadKey: 200000000000001}}})
			th, _ := p.threadOf(peer)
			request := c.want == provider.FolderRequests
			if th.Folder != c.want || !th.Encrypted || filter.Keep(th, me) == request || filter.Held(th, me) != request {
				t.Fatalf("%s: %+v", c.folder, th)
			}
			delivered := 0
			for _, e := range got() {
				if e.Kind == provider.EventMessage && e.Message.ID == "1" {
					delivered++
				}
			}
			if want := map[bool]int{false: 1}[request]; delivered != want || len(p.requests) != 1-want {
				t.Fatalf("%s: the message that waited was delivered %d times, %d held", c.folder, delivered, len(p.requests))
			}
		}
	}
}
