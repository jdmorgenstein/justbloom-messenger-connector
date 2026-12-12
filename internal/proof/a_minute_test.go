package proof

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The minute-long tests. They are in the first file, so that they start first and the others run beside them.

// B and R5, at the real pace: the owner is away for a minute at an open question, and the network is gone. The run ends
// by itself within seconds, with no more than the cap of connections, and does not say that Facebook did it.
func TestAMinuteAtAnOpenQuestionAndReconnects(t *testing.T)  { aMinuteWithNoNetwork(t, "reconnect") }
func TestAMinuteAtAnOpenQuestionAndFailedDials(t *testing.T) { aMinuteWithNoNetwork(t, "down") }

func aMinuteWithNoNetwork(t *testing.T, op string) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("look")
	opts.Poll = time.Second // as it is in use
	before, after := 0, 0
	asked, ended := make(chan struct{}), make(chan struct{})
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Turn on Active Status") {
			before = len(list(o.markers, "connects"))
			o.fault("connect")
			close(asked)
			<-ended
			return "", true
		}
		return "", false
	}
	go func() {
		<-asked
		for range 60 {
			select {
			case <-ended:
				return
			case <-time.After(time.Second):
				put(o.markers, "queue", metaEvent{Op: op})
			}
		}
	}()
	began := time.Now()
	r, err := Run(context.Background(), opts)
	took := time.Since(began)
	<-asked
	after = len(list(o.markers, "connects"))
	close(ended)
	if err != nil || r.Ended != "could_not_connect" || after-before > mostReconnects+1 || took > 40*time.Second {
		t.Fatalf("%v %s after %v, %d connects", err, r.Ended, took, after-before)
	}
	if find(t, r, "not_stopped").Verdict != NotObserved || strings.Contains(r.Summary(), "FACEBOOK STOPPED") || !strings.Contains(o.shown(), "That need not be Facebook") {
		t.Fatal(r.Summary())
	}
}

// A minute in which nothing happens ends nothing.
func TestAQuietMinuteAtAnOpenQuestion(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only = steps("look")
	opts.Poll = time.Second
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "Turn on Active Status") {
			time.Sleep(60 * time.Second)
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || r.Ended != "finished" || len(list(o.markers, "connects")) != 1 {
		t.Fatalf("%v %s %d connects", err, r.Ended, len(list(o.markers, "connects")))
	}
}

// R6: a minute at the open question of a refusal. The refusal ends by itself, and with it the new encrypted connections.
func TestAMinuteAtAnOpenRefusal(t *testing.T) {
	t.Parallel()
	o, opts, _ := start(t)
	opts.only, opts.RefuseMax = steps("refusals"), time.Second
	first, then := 0, 0
	o.on = func(text string) (string, bool) {
		if strings.Contains(text, "takes nothing") && first == 0 {
			o.text(askedText.FindString(text), strings.Contains(text, "is not end-to-end"), false, 0)
			time.Sleep(2 * time.Second)
			first = len(list(o.markers, "e2eeups"))
			time.Sleep(58 * time.Second)
			then = len(list(o.markers, "e2eeups"))
			return "", true
		}
		return "", false
	}
	r, err := Run(context.Background(), opts)
	if err != nil || first == 0 || then != first || first > mostBreaks || r.Ended != "finished" {
		t.Fatalf("%v %s: %d connections in 2 s, %d in a minute", err, r.Ended, first, then)
	}
	if c := find(t, r, "again_encrypted"); c.Verdict != NotObserved || !r.RefusedEncrypted.Late || !strings.Contains(o.shown(), "That took longer than") {
		t.Fatalf("%+v %+v", c, r.RefusedEncrypted)
	}
}
