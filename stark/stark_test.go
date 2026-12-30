//go:build stark

package stark

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	ps "zkpauth/proofsystem"
)

func must[T any](x T, err error) T {
	if err != nil {
		panic(err)
	}
	return x
}

func nonce() []byte {
	n := make([]byte, 16)
	rand.Read(n)
	return n
}

func TestProofs(t *testing.T) {
	for _, m := range []int{1, 4} {
		p, v, err := New(m)
		if err != nil {
			t.Fatal(err)
		}
		k := must(p.NewSecret())
		c := must(p.Commit(k))
		s, w, err := p.Witness(k, c, nonce())
		if err != nil {
			t.Fatal(err)
		}
		b := must(p.Serialize(must(p.Prove(w))))
		if err := v.Verify(s, must(v.Parse(s.T, b))); err != nil {
			t.Fatal("honest proof rejected:", err)
		}

		// Every changed public value must be rejected by the verifier.
		for i, x := range []ps.Statement{
			{C: must(p.Commit(must(p.NewSecret()))), N: s.N, T: s.T},
			{C: s.C, N: nonce(), T: s.T},
			{C: s.C, N: s.N, T: s.C},
		} {
			if err := v.Verify(x, must(v.Parse(s.T, b))); !errors.Is(err, ps.ErrVerify) {
				t.Errorf("changed statement %d: %v", i, err)
			}
		}

		// Changed, shortened and extended bytes: rejected, without a crash.
		for i := 0; i < len(b); i += len(b)/40 + 1 {
			x := bytes.Clone(b)
			x[i] ^= 1
			if proof, err := v.Parse(s.T, x); err == nil && v.Verify(s, proof) == nil {
				t.Errorf("changed byte %d accepted", i)
			}
			if _, err := v.Parse(s.T, b[:i]); err == nil {
				t.Errorf("proof with %d bytes accepted", i)
			}
		}
		if _, err := v.Parse(s.T, append(bytes.Clone(b), 0)); err == nil {
			t.Error("proof with an extra byte accepted")
		}
	}
}

func TestWrongSecret(t *testing.T) {
	p, v, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	c := must(p.Commit(must(p.NewSecret())))
	s, w, err := p.Witness(must(p.NewSecret()), c, nonce())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Prove(w); !errors.Is(err, ps.ErrProver) {
		t.Error("the prover must refuse a wrong secret:", err)
	}
	if err := v.Verify(s, must(p.ProveWithoutCheck(w))); !errors.Is(err, ps.ErrVerify) {
		t.Error("a forced proof must be rejected:", err)
	}
}
