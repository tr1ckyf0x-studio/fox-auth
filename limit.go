package foxauth

import (
	"net/netip"
	"sync"
	"time"
)

const (
	maxAccountAttempts = 10
	maxAddressAttempts = 30
	maxPasskeyBegins   = 60 // per address, see byPasskeyBegin
	maxOIDCStarts      = 60 // per address, see byOIDCStart
	attemptWindow      = 15 * time.Minute

	// maxLimiterKeys bounds memory against an attacker who invents a new key for every request.
	maxLimiterKeys = 10_000
)

// limiter allows each key a number of attempts per window. The window starts at a key's first
// counted attempt and is not extended by later ones. Nothing is stored on disk: a restart
// forgets everything, which is acceptable for a brake on guessing.
type limiter struct {
	now    func() time.Time
	limit  int
	window time.Duration

	mu      sync.Mutex
	entries map[string]*attempts
}

type attempts struct {
	count int
	start time.Time
}

func newLimiter(now func() time.Time, limit int, window time.Duration) *limiter {
	return &limiter{now: now, limit: limit, window: window, entries: make(map[string]*attempts)}
}

// take counts an attempt and says whether it may go on. A refused attempt is not counted, and
// retryAfter is how long until the window ends. Callers take before the expensive check, not
// after it: counting afterwards would let a burst of parallel guesses pass together.
func (l *limiter) take(key string) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	e := l.entries[key]
	if e != nil && !now.Before(e.start.Add(l.window)) {
		delete(l.entries, key)
		e = nil
	}
	if e == nil {
		if len(l.entries) >= maxLimiterKeys {
			l.makeRoom(now)
		}
		e = &attempts{start: now}
		l.entries[key] = e
	}
	if e.count >= l.limit {
		return false, e.start.Add(l.window).Sub(now)
	}
	e.count++
	return true, 0
}

// makeRoom frees at least one slot: all the expired keys, or, when every key is live, the oldest.
func (l *limiter) makeRoom(now time.Time) {
	var oldest string
	var oldestStart time.Time
	freed := false
	for k, e := range l.entries {
		if !now.Before(e.start.Add(l.window)) {
			delete(l.entries, k)
			freed = true
		} else if oldest == "" || e.start.Before(oldestStart) {
			oldest, oldestStart = k, e.start
		}
	}
	if !freed {
		delete(l.entries, oldest)
	}
}

// giveBack returns one attempt, for an attempt that turned out not to be a guess.
func (l *limiter) giveBack(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.entries[key]; e != nil {
		if e.count--; e.count <= 0 {
			delete(l.entries, key)
		}
	}
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// addressKey names a visitor for the limiter. An IPv6 visitor usually owns a whole /64, so the
// prefix is the unit, or one person could use a different address for every guess.
func addressKey(ip netip.Addr) string {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid():
		return "ip:unknown" // everyone whose address could not be read shares one budget
	case ip.Is6():
		return "ip:" + netip.PrefixFrom(ip, 64).Masked().String()
	}
	return "ip:" + ip.String()
}
