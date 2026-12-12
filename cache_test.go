package main

import "testing"

func TestCacheRoundTrip(t *testing.T) {
	c := newCache(16)
	n := mustName("example.test")
	e := &entry{rrs: []rr{{name: n, typ: typeA, ttl: 60}}}
	c.put(n, typeA, e, 60)

	got, ok := c.get(n, typeA)
	if !ok || len(got.rrs) != 1 {
		t.Fatal("expected one cached record")
	}
	if ttl := got.rrs[0].ttl; ttl == 0 || ttl > 60 {
		t.Fatalf("unexpected cached TTL: %d", ttl)
	}
	if got.rrs[0].name != n {
		t.Fatal("cached record name changed")
	}
	got.rrs[0].ttl = 1
	if e.rrs[0].ttl != 60 {
		t.Fatal("changing the returned TTL changed the stored record")
	}
}

func TestCacheFlush(t *testing.T) {
	c := newCache(16)
	n := mustName("example.test")
	c.put(n, typeA, &entry{rrs: []rr{{name: n, typ: typeA, ttl: 60}}}, 60)
	if count := c.flush(); count != 1 {
		t.Fatalf("flushed %d entries, want 1", count)
	}
	if _, ok := c.get(n, typeA); ok {
		t.Fatal("record still present after flush")
	}
}

func TestCacheDelete(t *testing.T) {
	c := newCache(16)
	n := mustName("example.test")
	c.put(n, typeA, &entry{rrs: []rr{{name: n, typ: typeA, ttl: 60}}}, 60)
	c.del(n, typeA)
	if _, ok := c.get(n, typeA); ok {
		t.Fatal("record still present after deletion")
	}
}
