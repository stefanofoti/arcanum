package ratelimit

import (
	"sync"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	t0 := time.Unix(1000, 0)
	b := New(2, 3, t0) // 2 per second, burst 3
	for i := 0; i < 3; i++ {
		if ok, _ := b.Allow(t0); !ok {
			t.Fatalf("burst token %d refused", i)
		}
	}
	ok, wait := b.Allow(t0)
	if ok || wait != 500*time.Millisecond {
		t.Fatalf("empty bucket: %v, wait %v", ok, wait)
	}
	if ok, _ := b.Allow(t0.Add(400 * time.Millisecond)); ok {
		t.Fatal("a token before it is refilled")
	}
	if ok, _ := b.Allow(t0.Add(500 * time.Millisecond)); !ok {
		t.Fatal("no token after the wait it gave")
	}
	// Never more than the burst, however long it rests.
	late := t0.Add(time.Hour)
	n := 0
	for ; n < 10; n++ {
		if ok, _ := b.Allow(late); !ok {
			break
		}
	}
	if n != 3 {
		t.Fatalf("%d tokens after an hour, want the burst of 3", n)
	}
}

// The refresh bucket of OP4: 3, then one every 5 minutes.
func TestSlowRefill(t *testing.T) {
	t0 := time.Unix(0, 0)
	b := New(1.0/300, 3, t0)
	for i := 0; i < 3; i++ {
		b.Allow(t0)
	}
	ok, wait := b.Allow(t0)
	if ok || wait < 299*time.Second || wait > 301*time.Second {
		t.Fatalf("%v %v", ok, wait)
	}
	if ok, _ := b.Allow(t0.Add(5 * time.Minute)); !ok {
		t.Fatal("no token after 5 minutes")
	}
	if ok, _ := b.Allow(t0.Add(5 * time.Minute)); ok {
		t.Fatal("two tokens after 5 minutes")
	}
}

func TestKeyedIsolationAndSweep(t *testing.T) {
	now := time.Unix(0, 0)
	k := NewKeyed(1, 1, func() time.Time { return now })
	if ok, _ := k.Allow("a"); !ok {
		t.Fatal("a")
	}
	if ok, _ := k.Allow("a"); ok {
		t.Fatal("a twice")
	}
	if ok, _ := k.Allow("b"); !ok {
		t.Fatal("b is affected by a")
	}
	if k.Size() != 2 {
		t.Fatalf("size %d", k.Size())
	}
	now = now.Add(2 * time.Minute) // both full again, and a sweep is due
	if ok, _ := k.Allow("c"); !ok {
		t.Fatal("c")
	}
	if k.Size() != 1 {
		t.Fatalf("size %d after the sweep, want only c", k.Size())
	}
	if ok, _ := k.Allow("a"); !ok {
		t.Fatal("a refused after its bucket was dropped")
	}
}

func TestBucketConcurrent(t *testing.T) {
	b := New(0, 100, time.Now())
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := b.Allow(time.Now()); ok {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if granted != 100 {
		t.Fatalf("%d granted of a burst of 100", granted)
	}
}

func TestSemaphore(t *testing.T) {
	s := NewSemaphore(2)
	done := make(chan struct{})
	first, second := s.Acquire(done), s.Acquire(done)
	if !first || !second || s.InUse() != 2 {
		t.Fatal("two places")
	}
	got := make(chan bool, 1)
	go func() { got <- s.Acquire(done) }()
	select {
	case <-got:
		t.Fatal("a third holder got in")
	case <-time.After(50 * time.Millisecond):
	}
	s.Release()
	if !<-got {
		t.Fatal("the waiter did not get the freed place")
	}
	// A waiter gives up when done closes.
	close(done)
	if s.Acquire(done) {
		t.Fatal("acquired a full semaphore after done")
	}
}
