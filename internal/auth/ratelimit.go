package auth

import (
	"sync"
	"time"
)

// RateLimiter enforces fixed-window request quotas per key (e.g. client IP or email).
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]rateWindow
	now     func() time.Time
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

// NewRateLimiter constructs a RateLimiter permitting limit requests per window per key.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limit:   limit,
		window:  window,
		entries: make(map[string]rateWindow),
		now:     time.Now,
	}
}

// Allow reports whether key is within quota and returns the retry delay if throttled.
func (rl *RateLimiter) Allow(key string) (bool, time.Duration) {
	if rl.limit <= 0 || rl.window <= 0 {
		return true, 0
	}
	now := rl.now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	w, ok := rl.entries[key]
	if !ok || !now.Before(w.resetAt) {
		rl.entries[key] = rateWindow{
			count:   1,
			resetAt: now.Add(rl.window),
		}
		return true, 0
	}

	if w.count >= rl.limit {
		return false, w.resetAt.Sub(now)
	}
	w.count++
	rl.entries[key] = w
	return true, 0
}
