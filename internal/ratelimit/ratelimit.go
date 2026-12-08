// Package ratelimit is a small fixed-window counter kept in memory. It slows
// down guessing on auth endpoints; progressive lockout of an account is in
// package sessions (persisted, so restarts don't reset it).
package ratelimit

import (
	"sync"
	"time"
)

type Limiter struct {
	max    int
	window time.Duration

	mu   sync.Mutex
	hits map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

func New(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, hits: map[string]*bucket{}}
}

// Allow records one attempt for key and says whether it is within the limit.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.hits[key]
	if b == nil || now.Sub(b.start) >= l.window {
		if len(l.hits) > 10_000 {
			l.sweep(now)
		}
		b = &bucket{start: now}
		l.hits[key] = b
	}
	b.n++
	return b.n <= l.max
}

func (l *Limiter) sweep(now time.Time) {
	for k, b := range l.hits {
		if now.Sub(b.start) >= l.window {
			delete(l.hits, k)
		}
	}
}

// Exceeded reports whether key is already over the limit, without counting
// an attempt. Use it with Allow to count only failures.
func (l *Limiter) Exceeded(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.hits[key]
	return b != nil && now.Sub(b.start) < l.window && b.n >= l.max
}
