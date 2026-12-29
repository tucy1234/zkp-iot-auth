package session

import (
	"errors"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/consensys/gnark/logger"

	"zkpauth/groth16"
)

func setup(t *testing.T) (*Gateway, *Device, *Device) {
	t.Helper()
	logger.Disable()
	p, v, err := groth16.QuickSetup(1)
	check(t, err)
	g := NewGateway(v, time.Minute)
	var d [2]*Device
	for i, id := range []string{"a", "b"} {
		d[i], err = NewDevice(id, p)
		check(t, err)
		check(t, g.Register(id, d[i].C))
	}
	return g, d[0], d[1]
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func answer(t *testing.T, g *Gateway, d *Device) Response {
	t.Helper()
	ch, err := g.NewChallenge(d.ID)
	check(t, err)
	r, err := d.Answer(ch)
	check(t, err)
	return r
}

func wantSession(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrSession) {
		t.Fatalf("want a session error, got %v", err)
	}
}

func TestNonceTable(t *testing.T) {
	g, a, b := setup(t)

	r := answer(t, g, a)
	check(t, g.Handle(r))
	wantSession(t, g.Handle(r)) // replay

	r = answer(t, g, a)
	r.ID = b.ID
	wantSession(t, g.Handle(r)) // nonce of another device

	r = answer(t, g, a)
	g.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	wantSession(t, g.Handle(r)) // expired

	if g.Register("a", b.C) == nil {
		t.Fatal("a registered device was replaced")
	}
	if _, err := g.NewChallenge("unknown"); err == nil {
		t.Fatal("unknown device got a nonce")
	}
}

func TestSimultaneousCopies(t *testing.T) {
	g, a, _ := setup(t)
	for range 20 {
		r := answer(t, g, a)
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if g.Handle(r) == nil {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 1 {
			t.Fatalf("%d copies accepted, want exactly 1", accepted.Load())
		}
	}
}

func TestHTTP(t *testing.T) {
	g, a, _ := setup(t)
	server := httptest.NewServer(g.Handler())
	defer server.Close()
	c := &Client{URL: server.URL}
	ch, err := c.Challenge(a.ID)
	check(t, err)
	r, err := a.Answer(ch)
	check(t, err)
	d, err := c.Send(r)
	check(t, err)
	if !d.Accepted {
		t.Fatalf("rejected: %+v", d)
	}
	d, err = c.Send(r)
	check(t, err)
	if d.Accepted || d.DecidedBy != ErrSession.Error() {
		t.Fatalf("replay: %+v", d)
	}
}
