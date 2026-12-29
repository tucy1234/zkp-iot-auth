package attack

import (
	"testing"

	"github.com/consensys/gnark/logger"

	g16 "zkpauth/groth16"
	ps "zkpauth/proofsystem"
)

// The attack prover must produce accepted proofs for a true statement.
// Otherwise a rejection in test T2 would say nothing.
func TestProveWithoutCheckWorksForTrueStatement(t *testing.T) {
	logger.Disable()
	p, v, err := g16.QuickSetup(1)
	if err != nil {
		t.Fatal(err)
	}
	k, err := p.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.Commit(k)
	if err != nil {
		t.Fatal(err)
	}
	s, w, err := p.Witness(k, c, make([]byte, ps.NonceSize))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ProveWithoutCheck(p, w, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := g16.Encode(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Check(v, s, b); err != nil {
		t.Fatal(err)
	}
}
