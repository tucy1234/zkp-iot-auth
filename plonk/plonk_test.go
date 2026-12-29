package plonk

import (
	"bytes"
	"errors"
	"testing"

	"github.com/consensys/gnark/logger"

	ps "zkpauth/proofsystem"
)

func init() { logger.Disable() }

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("want an error from %q, got %v", target, err)
	}
}

// honest returns a valid statement and proof together with the secret.
func honest(t *testing.T, p *Prover) (k []byte, s ps.Statement, proof []byte) {
	t.Helper()
	k, err := p.NewSecret()
	check(t, err)
	c, err := p.Commit(k)
	check(t, err)
	n := bytes.Repeat([]byte{7}, ps.NonceSize)
	a, err := ps.Respond(p, k, c, n)
	check(t, err)
	return k, ps.Statement{C: c, N: n, T: a.T}, a.Proof
}

func TestChainLengths(t *testing.T) {
	for _, m := range []int{1, 4, 16} {
		p, v, err := QuickSetup(m)
		check(t, err)
		// 347 gates per hash step: m steps for c, two for t, two final checks.
		if got, expected := p.Constraints.GetNbConstraints(), 347*(m+2)+2; got != expected {
			t.Fatalf("m=%d: %d constraints, expected %d", m, got, expected)
		}
		_, s, proof := honest(t, p)
		check(t, ps.Check(v, s, proof))
	}
}

// Two proofs of the same statement must differ in every point, because each
// one is hidden with new random values.
func TestProofsAreHidden(t *testing.T) {
	p, v, err := QuickSetup(1)
	check(t, err)
	k, s, first := honest(t, p)
	a, err := ps.Respond(p, k, s.C, s.N)
	check(t, err)
	check(t, ps.Check(v, s, first))
	check(t, ps.Check(v, s, a.Proof))
	for i := 0; i < ValuesLengthAt; i += 48 {
		if bytes.Equal(first[i:i+48], a.Proof[i:i+48]) {
			t.Fatalf("the point at byte %d is the same in both proofs", i)
		}
	}
}

func TestRejections(t *testing.T) {
	p, v, err := QuickSetup(1)
	check(t, err)
	_, s, proof := honest(t, p)
	k2, s2, proof2 := honest(t, p)

	_, err = ps.Respond(p, k2, s.C, s.N)
	want(t, err, ps.ErrProver)
	want(t, ps.Check(v, s, proof2), ps.ErrVerify)
	want(t, ps.Check(v, ps.Statement{C: s2.C, N: s.N, T: s.T}, proof), ps.ErrVerify)
	want(t, ps.Check(v, ps.Statement{C: s.C, N: make([]byte, ps.NonceSize), T: s.T}, proof), ps.ErrVerify)
	want(t, ps.Check(v, ps.Statement{C: s.C, N: s.N, T: s2.T}, proof), ps.ErrVerify)

	for i := range proof {
		bad := bytes.Clone(proof)
		bad[i] ^= 1
		if ps.Check(v, s, bad) == nil {
			t.Fatalf("accepted with a changed bit in byte %d", i)
		}
	}
}

func TestCeremonyAndFiles(t *testing.T) {
	p, v, report, err := Setup(1, 2, nil)
	check(t, err)
	if report.Constraints != 1043 || report.DomainSize != 2048 {
		t.Fatalf("unexpected report: %+v", report)
	}
	dir := t.TempDir()
	check(t, p.Save(dir))
	check(t, v.Save(dir))
	p2, err := LoadProver(dir)
	check(t, err)
	v2, err := LoadVerifier(dir)
	check(t, err)
	_, s, proof := honest(t, p2)
	check(t, ps.Check(v2, s, proof))
	check(t, ps.Check(v, s, proof))
}
