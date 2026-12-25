package stats

import (
	"testing"
	"time"
)

func TestMinutesRollOver(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	stats := New(func() time.Time { return now })
	stats.Count(Blocked)
	stats.Count(Cached)
	now = now.Add(time.Minute)
	stats.Count(Forwarded)
	snapshot := stats.Snapshot()
	last := len(snapshot.Minutes) - 1
	if len(snapshot.Minutes) != minutesKept || snapshot.Minutes[last].Answered != 1 ||
		snapshot.Minutes[last-1].Blocked != 1 || snapshot.Minutes[last-1].Answered != 1 {
		t.Errorf("minutes = %+v", snapshot.Minutes[last-1:])
	}
	now = now.Add(time.Hour)
	stats.Count(Blocked)
	snapshot = stats.Snapshot()
	var kept uint64
	for _, minute := range snapshot.Minutes {
		kept += minute.Answered + minute.Blocked
	}
	if kept != 1 || snapshot.Total != 4 || snapshot.Outcomes[Blocked] != 2 {
		t.Errorf("kept %d, snapshot %+v", kept, snapshot)
	}
}
