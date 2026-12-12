package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------- cache

type ckey struct {
	n name
	t uint16
}

// entry is a cached RRset or a cached negative answer. For negative answers
// rrs holds the SOA (if the server sent one) and rcode says which kind.
type entry struct {
	rrs   []rr
	exp   int64
	ttl   uint32      // as cached, to tell when it is nearly used up
	pf    atomic.Bool // a prefetch for it is under way
	neg   bool
	rcode int

	// DNSSEC: the RRSIGs over rrs, and the records proving a denial (or
	// that a wildcard answer is legitimate). Kept only when validating.
	sigs, proof []rr
	memo        atomic.Pointer[vmemo] // last validation verdict
	orig        *entry                // for copies: the cached entry
}

// copyOut returns a copy of the entry with every TTL set to ttl.
func (e *entry) copyOut(ttl uint32) *entry {
	out := &entry{neg: e.neg, rcode: e.rcode, orig: e}
	for _, src := range []struct {
		from []rr
		to   *[]rr
	}{{e.rrs, &out.rrs}, {e.sigs, &out.sigs}, {e.proof, &out.proof}} {
		if src.from == nil {
			continue
		}
		*src.to = make([]rr, len(src.from))
		copy(*src.to, src.from)
		for i := range *src.to {
			(*src.to)[i].ttl = ttl
		}
	}
	return out
}

type cache struct {
	mu    sync.RWMutex
	m     map[ckey]*entry
	max   int
	stale int64 // seconds an expired entry is kept for serve-stale
}

func newCache(max int) *cache { return &cache{m: make(map[ckey]*entry), max: max} }

// get returns a copy of the entry with TTLs counted down.
func (c *cache) get(n name, t uint16) (*entry, bool) {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil {
		return nil, false
	}
	left := e.exp - time.Now().Unix()
	if left <= 0 {
		return nil, false
	}
	return e.copyOut(uint32(left)), true
}

// staleTTL is the TTL given with stale answers (RFC 8767 suggests 30s).
const staleTTL = 30

// getStale is get for serve-stale: an entry that expired less than the
// stale window ago is returned, with a TTL of 30 seconds.
func (c *cache) getStale(n name, t uint16) (*entry, bool) {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil || e.exp+c.stale <= time.Now().Unix() {
		return nil, false
	}
	return e.copyOut(staleTTL), true
}

// nearlyExpired says whether a cached answer has used up 90% of its TTL,
// and claims the prefetch if so (only one per entry).
func (c *cache) nearlyExpired(n name, t uint16) bool {
	c.mu.RLock()
	e := c.m[ckey{n, t}]
	c.mu.RUnlock()
	if e == nil || e.neg || e.ttl < 10 {
		return false
	}
	left := e.exp - time.Now().Unix()
	return left > 0 && left*10 < int64(e.ttl) && e.pf.CompareAndSwap(false, true)
}

func (c *cache) put(n name, t uint16, e *entry, ttl uint32) {
	if ttl == 0 {
		return
	}
	now := time.Now().Unix()
	e.exp = now + int64(ttl)
	e.ttl = ttl
	c.mu.Lock()
	if len(c.m) >= c.max {
		// Make room: drop expired entries seen in a bounded scan, and if
		// that frees nothing, drop a handful of arbitrary ones.
		seen, freed := 0, 0
		for k, v := range c.m {
			if seen++; v.exp+c.stale <= now || (freed == 0 && seen > 200) {
				delete(c.m, k)
				freed++
			}
			if seen > 256 {
				break
			}
		}
	}
	c.m[ckey{n, t}] = e
	c.mu.Unlock()
}

func (c *cache) del(n name, t uint16) {
	c.mu.Lock()
	delete(c.m, ckey{n, t})
	c.mu.Unlock()
}

func (c *cache) setMax(n int) {
	c.mu.Lock()
	c.max = n
	c.mu.Unlock()
}

func (c *cache) flush() int {
	c.mu.Lock()
	n := len(c.m)
	c.m = make(map[ckey]*entry)
	c.mu.Unlock()
	return n
}
