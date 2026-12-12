package meta

import (
	"testing"
	"time"
)

// T120 step 5, "Reading the inbox on" (criterion 32): when one folder's reading ends.
func TestWhenAFoldersReadingEnds(t *testing.T) {
	mark := time.UnixMilli(10_000_000_000)
	at := func(ms int64) time.Time { return time.UnixMilli(ms) }
	r := func(ms, key int64, more bool) threadRange { return threadRange{time: ms, key: key, more: more} }
	type step struct {
		got   threadRange
		ok    bool
		chats []int64
		now   time.Time
		ended bool
	}
	from := r(mark.UnixMilli()-1000, 7, true)
	hourOld := mark.Add(-time.Hour).UnixMilli()
	for _, x := range []struct {
		name  string
		steps []step
	}{
		{"a range more than an hour older than the mark", []step{{r(hourOld-1, 8, true), true, nil, at(0), true}}},
		{"one exactly an hour older goes on", []step{{r(hourOld, 8, true), true, nil, at(0), false}}},
		{"0 is no time", []step{{r(0, 8, true), true, nil, at(0), false}}},
		{"nothing before", []step{{r(mark.UnixMilli(), 8, false), true, nil, at(0), true}}},
		{"no range ends nothing", []step{{r(hourOld-1, 8, false), false, nil, at(0), false}}},
		{"one still loading is none", []step{{threadRange{time: hourOld - 1, key: 8, loading: true}, true, nil, at(0), false}}},
		{"the same range twice, a minute apart", []step{{from, true, nil, at(0), false}, {from, true, nil, at(59_999), false}, {from, true, nil, at(60_000), true}}},
		{"the same range twice, but a new chat came", []step{{from, true, []int64{5}, at(0), false}, {from, true, nil, at(60_000), false}, {from, true, nil, at(120_000), true}}},
		{"a chat the reading had is not new", []step{{r(mark.UnixMilli()-500, 6, true), true, []int64{5}, at(0), false}, {r(mark.UnixMilli()-500, 6, true), true, []int64{5}, at(1000), false}, {r(mark.UnixMilli()-500, 6, true), true, []int64{5}, at(61_000), true}}},
		{"a range that moved starts the count again", []step{{from, true, nil, at(0), false}, {r(mark.UnixMilli()-2000, 9, true), true, nil, at(30_000), false}, {r(mark.UnixMilli()-2000, 9, true), true, nil, at(70_000), false}, {r(mark.UnixMilli()-2000, 9, true), true, nil, at(130_000), true}}},
	} {
		f := newFolderReading(from)
		for i, s := range x.steps {
			if got := f.answer(s.got, s.ok, s.chats, mark, s.now); got != s.ended {
				t.Fatalf("%s, step %d: ended %v", x.name, i, got)
			}
		}
		if len(x.steps) == 1 && !x.steps[0].ended && f.from != x.steps[0].got && x.steps[0].ok && !x.steps[0].got.loading {
			t.Fatalf("%s: the next page is not asked from the range that came", x.name)
		}
	}
}
