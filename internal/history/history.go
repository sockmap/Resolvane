package history

import (
	"sync"
	"time"
)

type Entry struct {
	Time     time.Time `json:"time"`
	Domain   string    `json:"domain"`
	Type     string    `json:"type"`
	Outcome  string    `json:"outcome"`
	Rule     string    `json:"rule"`
	List     string    `json:"list"`
	Duration float64   `json:"duration_ms"`
}

type History struct {
	mutex   sync.Mutex
	enabled bool
	limit   int
	ring    []Entry
	next    int
}

func New(enabled bool, limit int) *History {
	return &History{enabled: enabled, limit: limit}
}

func (h *History) Record(entry Entry) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if !h.enabled || h.limit <= 0 {
		return
	}
	if len(h.ring) < h.limit {
		h.ring = append(h.ring, entry)
		return
	}
	h.ring[h.next] = entry
	h.next = (h.next + 1) % h.limit
}

func (h *History) SetEnabled(enabled bool) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	h.enabled = enabled
	if !enabled {
		h.ring, h.next = nil, 0
	}
}

func (h *History) Enabled() bool {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.enabled
}

func (h *History) Newest(count int) []Entry {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	count = min(count, len(h.ring))
	entries := make([]Entry, 0, count)
	for offset := 1; offset <= count; offset++ {
		entries = append(entries, h.ring[(h.next-offset+len(h.ring))%len(h.ring)])
	}
	return entries
}
