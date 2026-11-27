// Package ratelimit holds the in-process token buckets of design OP4. They
// are per process: a limit protects a process, a caller or a connection from a
// burst, and is not a quota shared by several processes.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// Bucket is a token bucket: capacity Burst, refilled at Rate tokens per second.
// The zero value is not usable; use New.
type Bucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

// New returns a full bucket.
func New(rate float64, burst int, now time.Time) *Bucket {
	return &Bucket{rate: rate, burst: float64(burst), tokens: float64(burst), last: now}
}

func (b *Bucket) refill(now time.Time) {
	if d := now.Sub(b.last); d > 0 {
		b.tokens = math.Min(b.burst, b.tokens+d.Seconds()*b.rate)
		b.last = now
	}
}

// Allow takes one token. When there is none it returns false and the time
// until one is available.
func (b *Bucket) Allow(now time.Time) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	if b.rate <= 0 {
		return false, time.Hour
	}
	return false, time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
}

func (b *Bucket) full(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(now)
	return b.tokens >= b.burst
}

// Keyed is a set of buckets with the same rate and burst, one per key (a
// caller, a connection, a caller and user). A bucket that is full again is
// the same as one never made, so it is dropped: memory follows the keys that
// are active, not the keys that ever were.
type Keyed struct {
	rate  float64
	burst int
	now   func() time.Time

	mu        sync.Mutex
	buckets   map[string]*Bucket
	lastSweep time.Time
}

// NewKeyed returns an empty set. now may be nil.
func NewKeyed(rate float64, burst int, now func() time.Time) *Keyed {
	if now == nil {
		now = time.Now
	}
	return &Keyed{rate: rate, burst: burst, now: now, buckets: map[string]*Bucket{}, lastSweep: now()}
}

// Allow takes one token from the bucket of key.
func (k *Keyed) Allow(key string) (bool, time.Duration) {
	now := k.now()
	k.mu.Lock()
	if now.Sub(k.lastSweep) > time.Minute {
		for key, b := range k.buckets {
			if b.full(now) {
				delete(k.buckets, key)
			}
		}
		k.lastSweep = now
	}
	b, ok := k.buckets[key]
	if !ok {
		b = New(k.rate, k.burst, now)
		k.buckets[key] = b
	}
	k.mu.Unlock()
	return b.Allow(now)
}

// Size is the number of buckets held.
func (k *Keyed) Size() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.buckets)
}

// Semaphore limits concurrent work.
type Semaphore struct{ ch chan struct{} }

// NewSemaphore allows n concurrent holders.
func NewSemaphore(n int) *Semaphore { return &Semaphore{ch: make(chan struct{}, n)} }

// Acquire waits for a place, or for done.
func (s *Semaphore) Acquire(done <-chan struct{}) bool {
	select {
	case s.ch <- struct{}{}:
		return true
	case <-done:
		return false
	}
}

// Release gives the place back.
func (s *Semaphore) Release() { <-s.ch }

// InUse is the number of holders.
func (s *Semaphore) InUse() int { return len(s.ch) }
