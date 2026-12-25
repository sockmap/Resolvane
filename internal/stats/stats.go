package stats

import (
	"sync"
	"time"
)

type Outcome string

const (
	Forwarded Outcome = "forwarded"
	Cached    Outcome = "cached"
	Blocked   Outcome = "blocked"
	Local     Outcome = "local"
	Rebinding Outcome = "rebinding"
	Failed    Outcome = "failed"
	Limited   Outcome = "limited"
	Rejected  Outcome = "rejected"
)

const minutesKept = 60

type Minute struct {
	Start    time.Time `json:"start"`
	Answered uint64    `json:"answered"`
	Blocked  uint64    `json:"blocked"`
}

type Snapshot struct {
	Started  time.Time          `json:"started"`
	Total    uint64             `json:"total"`
	Outcomes map[Outcome]uint64 `json:"outcomes"`
	Minutes  []Minute           `json:"minutes"`
}

type Stats struct {
	now      func() time.Time
	mutex    sync.Mutex
	started  time.Time
	total    uint64
	outcomes map[Outcome]uint64
	minutes  [minutesKept]Minute
}

func New(now func() time.Time) *Stats {
	if now == nil {
		now = time.Now
	}
	return &Stats{now: now, started: now(), outcomes: map[Outcome]uint64{}}
}

func (s *Stats) Count(outcome Outcome) {
	start := s.now().Truncate(time.Minute)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.total++
	s.outcomes[outcome]++
	slot := &s.minutes[start.Unix()/60%minutesKept]
	if !slot.Start.Equal(start) {
		*slot = Minute{Start: start}
	}
	if outcome == Blocked {
		slot.Blocked++
	} else {
		slot.Answered++
	}
}

func (s *Stats) Snapshot() Snapshot {
	current := s.now().Truncate(time.Minute)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	snapshot := Snapshot{Started: s.started, Total: s.total, Outcomes: map[Outcome]uint64{}}
	for _, outcome := range []Outcome{Forwarded, Cached, Blocked, Local, Rebinding, Failed, Limited, Rejected} {
		snapshot.Outcomes[outcome] = s.outcomes[outcome]
	}
	for age := minutesKept - 1; age >= 0; age-- {
		start := current.Add(-time.Duration(age) * time.Minute)
		minute := s.minutes[start.Unix()/60%minutesKept]
		if !minute.Start.Equal(start) {
			minute = Minute{Start: start}
		}
		snapshot.Minutes = append(snapshot.Minutes, minute)
	}
	return snapshot
}
