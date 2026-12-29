package attack

import (
	"errors"
	"testing"

	"github.com/consensys/gnark/logger"

	pk "zkpauth/plonk"
	ps "zkpauth/proofsystem"
)

// The attack prover must produce accepted proofs for a true statement, and
// also finish for a false one. Otherwise test T2 would say nothing.
func TestProvePlonkWithoutCheck(t *testing.T) {
	logger.Disable()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p, v, err := pk.QuickSetup(1)
	check(err)
	k, err := p.NewSecret()
	check(err)
	c, err := p.Commit(k)
	check(err)
	wrong, err := p.NewSecret()
	check(err)

	try := func(secret []byte) error {
		s, w, err := p.Witness(secret, c, make([]byte, ps.NonceSize))
		check(err)
		proof, err := ProvePlonkWithoutCheck(p, w)
		check(err)
		b, err := pk.Encode(proof)
		check(err)
		return ps.Check(v, s, b)
	}
	check(try(k))
	if err := try(wrong); !errors.Is(err, ps.ErrVerify) {
		t.Fatalf("want a rejection by the verifier, got %v", err)
	}
}

func TestWeakPlonk(t *testing.T) {
	same, other, err := WeakPlonkProof()
	t.Logf("same nonce: %v, other nonce: %v", same, other)
	if err != nil || same != nil {
		t.Fatal(err, same)
	}
}
