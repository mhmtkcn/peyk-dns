package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDoHRequestLimit(t *testing.T) {
	for i := 0; i < cap(dohRequestSlots); i++ {
		dohRequestSlots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(dohRequestSlots); i++ {
			<-dohRequestSlots
		}
	}()
	w := httptest.NewRecorder()
	var r resolver
	r.dohHandler(w, httptest.NewRequest("GET", "/dns-query", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d", w.Code)
	}
}
func TestDoHConnPermitReleasedOnce(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	dohConnSlots <- struct{}{}
	c := &dohConn{Conn: a}
	c.Close()
	c.Close()
	if len(dohConnSlots) != 0 {
		t.Fatal("permit leaked")
	}
}
