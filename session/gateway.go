// Package session contains the protocol between device and gateway. It does not
// know which proof system is used.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	ps "zkpauth/proofsystem"
)

// ErrSession means that the nonce check of the gateway rejected the answer.
var ErrSession = errors.New("session check")

// Challenge is the message from the gateway to the device.
type Challenge struct {
	Session string `json:"session"`
	Nonce   []byte `json:"nonce"`
}

// Response is the answer of the device.
type Response struct {
	ID      string `json:"id"`
	Session string `json:"session"`
	T       []byte `json:"t"`
	Proof   []byte `json:"proof"`
}

// entry is one row of the nonce table.
type entry struct {
	id     string
	nonce  []byte
	expiry time.Time
	used   bool
}

// Gateway stores c for each device and remembers every nonce it has given out.
type Gateway struct {
	verifier ps.Verifier
	lifetime time.Duration
	Now      func() time.Time // the clock, replaceable in tests

	mu       sync.Mutex // protects the two tables
	devices  map[string][]byte
	sessions map[string]*entry
}

// NewGateway returns a gateway whose nonces are valid for the given time.
func NewGateway(v ps.Verifier, lifetime time.Duration) *Gateway {
	return &Gateway{
		verifier: v, lifetime: lifetime, Now: time.Now,
		devices: map[string][]byte{}, sessions: map[string]*entry{},
	}
}

// Register stores c for a device. It must be called over a trusted channel.
func (g *Gateway) Register(id string, c []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.devices[id]; exists {
		return fmt.Errorf("device %q is already registered", id)
	}
	g.devices[id] = c
	return nil
}

// NewChallenge creates a fresh nonce for a registered device.
func (g *Gateway) NewChallenge(id string) (Challenge, error) {
	random := make([]byte, 16+ps.NonceSize)
	if _, err := rand.Read(random); err != nil {
		return Challenge{}, err
	}
	ch := Challenge{Session: hex.EncodeToString(random[:16]), Nonce: random[16:]}

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.devices[id]; !ok {
		return Challenge{}, fmt.Errorf("%w: unknown device", ErrSession)
	}
	now := g.Now()
	for s, e := range g.sessions { // forget expired nonces, they are rejected anyway
		if now.After(e.expiry) {
			delete(g.sessions, s)
		}
	}
	g.sessions[ch.Session] = &entry{id: id, nonce: ch.Nonce, expiry: now.Add(g.lifetime)}
	return ch, nil
}

// Handle decides about an answer. A nil error means accept.
func (g *Gateway) Handle(r Response) error {
	// 1. Parse: are the bytes well-formed?
	proof, err := g.verifier.Parse(r.T, r.Proof)
	if err != nil {
		return err
	}
	// 2. Session check: was this nonce given to this device, and is it unused?
	c, nonce, err := g.lookup(r)
	if err != nil {
		return err
	}
	// 3. Verify with the gateway's own c and n, never with values from the device.
	if err := g.verifier.Verify(ps.Statement{C: c, N: nonce, T: r.T}, proof); err != nil {
		return err
	}
	// 4. Mark the nonce as used. Only one request can win here.
	return g.consume(r)
}

func (g *Gateway) lookup(r Response) (c, nonce []byte, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, err := g.valid(r)
	if err != nil {
		return nil, nil, err
	}
	return g.devices[e.id], e.nonce, nil
}

func (g *Gateway) consume(r Response) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, err := g.valid(r) // check again: another copy may have been faster
	if err != nil {
		return err
	}
	e.used = true
	return nil
}

// valid returns the table row if the nonce can still be used. The caller holds mu.
func (g *Gateway) valid(r Response) (*entry, error) {
	e, ok := g.sessions[r.Session]
	switch {
	case !ok:
		return nil, fmt.Errorf("%w: unknown session", ErrSession)
	case e.id != r.ID:
		return nil, fmt.Errorf("%w: nonce belongs to another device", ErrSession)
	case g.Now().After(e.expiry):
		return nil, fmt.Errorf("%w: nonce expired", ErrSession)
	case e.used:
		return nil, fmt.Errorf("%w: nonce already used", ErrSession)
	}
	return e, nil
}

// Component names the part that decided about an answer.
func Component(err error) string {
	if errors.Is(err, ErrSession) {
		return ErrSession.Error()
	}
	return ps.Component(err)
}
