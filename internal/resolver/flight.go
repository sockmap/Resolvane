package resolver

import (
	"context"
	"sync"

	"github.com/sockmap/Resolvane/internal/cache"
	"github.com/sockmap/Resolvane/internal/wire"
)

type flight struct {
	done    chan struct{}
	message *wire.Message
	err     error
}

type flights struct {
	mutex  sync.Mutex
	active map[cache.Key]*flight
}

func (f *flights) join(ctx context.Context, key cache.Key, fetch func() (*wire.Message, error)) (*wire.Message, error) {
	key.Name = key.Name.Fold()
	f.mutex.Lock()
	current, joined := f.active[key]
	if !joined {
		current = &flight{done: make(chan struct{})}
		f.active[key] = current
		go func() {
			current.message, current.err = fetch()
			f.mutex.Lock()
			delete(f.active, key)
			f.mutex.Unlock()
			close(current.done)
		}()
	}
	f.mutex.Unlock()
	select {
	case <-current.done:
		return current.message, current.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
