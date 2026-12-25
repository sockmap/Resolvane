package cache

import (
	"container/list"
	"sync"
	"time"

	"github.com/sockmap/Resolvane/internal/wire"
)

const recordOverhead = 64

type Key struct {
	Name             wire.Name
	Type             wire.Type
	Class            wire.Class
	DNSSECOK         bool
	CheckingDisabled bool
}

type Options struct {
	MaxEntries     int
	MaxBytes       int
	MaxTTL         time.Duration
	MaxNegativeTTL time.Duration
	Now            func() time.Time
}

type entry struct {
	key     Key
	message *wire.Message
	size    int
	stored  time.Time
	expires time.Time
}

type Stats struct {
	Entries    int    `json:"entries"`
	Bytes      int    `json:"bytes"`
	MaxEntries int    `json:"max_entries"`
	MaxBytes   int    `json:"max_bytes"`
	Hits       uint64 `json:"hits"`
	Misses     uint64 `json:"misses"`
	Evictions  uint64 `json:"evictions"`
}

type Cache struct {
	options Options
	mutex   sync.Mutex
	entries map[Key]*list.Element
	recent  *list.List
	stats   Stats
}

func New(options Options) *Cache {
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Cache{options: options, entries: map[Key]*list.Element{}, recent: list.New()}
}

func (c *Cache) Get(key Key) (*wire.Message, bool) {
	key.Name = key.Name.Fold()
	c.mutex.Lock()
	defer c.mutex.Unlock()
	element, found := c.entries[key]
	now := c.options.Now()
	if found && !now.Before(element.Value.(*entry).expires) {
		c.remove(element)
		found = false
	}
	if !found {
		c.stats.Misses++
		return nil, false
	}
	c.stats.Hits++
	c.recent.MoveToFront(element)
	stored := element.Value.(*entry)
	return aged(stored.message, now.Sub(stored.stored)), true
}

func (c *Cache) Put(key Key, message *wire.Message) bool {
	lifetime := c.lifetime(message)
	if lifetime <= 0 || c.options.MaxEntries <= 0 {
		return false
	}
	key.Name = key.Name.Fold()
	size := sizeOf(message)
	if size > c.options.MaxBytes {
		return false
	}
	now := c.options.Now()
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if previous, found := c.entries[key]; found {
		c.remove(previous)
	}
	for len(c.entries) >= c.options.MaxEntries || c.stats.Bytes+size > c.options.MaxBytes {
		c.remove(c.recent.Back())
		c.stats.Evictions++
	}
	c.entries[key] = c.recent.PushFront(&entry{
		key: key, message: message, size: size, stored: now, expires: now.Add(lifetime),
	})
	c.stats.Bytes += size
	return true
}

func (c *Cache) Flush() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.entries = map[Key]*list.Element{}
	c.recent.Init()
	c.stats.Bytes = 0
}

func (c *Cache) Stats() Stats {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	stats := c.stats
	stats.Entries = len(c.entries)
	stats.MaxEntries = c.options.MaxEntries
	stats.MaxBytes = c.options.MaxBytes
	return stats
}

func (c *Cache) remove(element *list.Element) {
	removed := c.recent.Remove(element).(*entry)
	delete(c.entries, removed.key)
	c.stats.Bytes -= removed.size
}

func (c *Cache) lifetime(message *wire.Message) time.Duration {
	if message.Truncated {
		return 0
	}
	negative := message.RCode == wire.RCodeNameError ||
		message.RCode == wire.RCodeSuccess && !answersQuestion(message)
	if negative {
		return min(negativeTTL(message), c.options.MaxNegativeTTL)
	}
	if message.RCode != wire.RCodeSuccess {
		return 0
	}
	return min(lowestTTL(message.Answers), c.options.MaxTTL)
}

func answersQuestion(message *wire.Message) bool {
	if len(message.Questions) != 1 {
		return false
	}
	for _, record := range message.Answers {
		if record.Type == message.Questions[0].Type {
			return true
		}
	}
	return false
}

func negativeTTL(message *wire.Message) time.Duration {
	for _, record := range message.Authorities {
		if minimum, isSOA := record.SOAMinimum(); isSOA {
			lifetime := min(seconds(record.TTL), seconds(minimum))
			if len(message.Answers) > 0 {
				lifetime = min(lifetime, lowestTTL(message.Answers))
			}
			return lifetime
		}
	}
	return 0
}

func lowestTTL(records []wire.Resource) time.Duration {
	lowest := seconds(records[0].TTL)
	for _, record := range records[1:] {
		lowest = min(lowest, seconds(record.TTL))
	}
	return lowest
}

func seconds(ttl uint32) time.Duration {
	if ttl > 1<<31-1 {
		return 0
	}
	return time.Duration(ttl) * time.Second
}

func sizeOf(message *wire.Message) int {
	size := recordOverhead
	for _, question := range message.Questions {
		size += len(question.Name) + recordOverhead
	}
	for _, records := range [][]wire.Resource{message.Answers, message.Authorities, message.Additionals} {
		for _, record := range records {
			size += len(record.Name) + len(record.Data) + recordOverhead
		}
	}
	return size
}

func aged(message *wire.Message, age time.Duration) *wire.Message {
	elapsed := uint32(max(age, 0) / time.Second)
	older := func(records []wire.Resource) []wire.Resource {
		if len(records) == 0 {
			return nil
		}
		copied := make([]wire.Resource, len(records))
		for index, record := range records {
			record.TTL -= min(record.TTL, elapsed)
			copied[index] = record
		}
		return copied
	}
	return &wire.Message{
		Header:      message.Header,
		Questions:   message.Questions,
		Answers:     older(message.Answers),
		Authorities: older(message.Authorities),
		Additionals: older(message.Additionals),
	}
}
