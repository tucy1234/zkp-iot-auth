// Package attack contains tools that imitate an attacker in the security tests.
package attack

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	"github.com/consensys/gnark/backend/groth16"
	impl "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"zkpauth/auth"
	g16 "zkpauth/groth16"
)

// Position of the public values in gnark's list of wires. Wire 0 is the constant 1.
const (
	wireC = 1
	wireT = 3
)

// ProveWithoutCheck is a Groth16 prover that never checks its witness. gnark's
// own prover stops when an equation is false; an attacker would remove this.
//
// w is a consistent witness for the attacker's own secret. If c and t are not
// nil, they replace the attacker's values after all other wires were computed,
// so the two final equations of the circuit become false.
//
// The steps follow Prove in gnark's backend/groth16/bls12-381/prove.go.
func ProveWithoutCheck(p *g16.Prover, w any, c, t *fr.Element) (groth16.Proof, error) {
	system := p.Constraints.(*cs.R1CS)
	pk := p.Key.(*impl.ProvingKey)
	solved, err := system.Solve(w.(witness.Witness))
	if err != nil {
		return nil, fmt.Errorf("the attacker's own witness must be consistent: %w", err)
	}
	wires := []fr.Element(solved.(*cs.R1CSSolution).W)
	if c != nil {
		wires[wireC] = *c
	}
	if t != nil {
		wires[wireT] = *t
	}

	h := quotient(system, wires, &pk.Domain)

	var r, s, rs fr.Element
	if _, err := r.SetRandom(); err != nil {
		return nil, err
	}
	if _, err := s.SetRandom(); err != nil {
		return nil, err
	}
	rs.Mul(&r, &s).Neg(&rs)
	delta := curve.BatchScalarMultiplicationG1(&pk.G1.Delta, []fr.Element{r, s, rs})

	cfg := ecc.MultiExpConfig{}
	var ar, bs1, krs, part curve.G1Jac
	var bs2, deltaS curve.G2Jac
	wiresA, wiresB := without(wires, pk.InfinityA), without(wires, pk.InfinityB)
	if _, err := ar.MultiExp(pk.G1.A, wiresA, cfg); err != nil {
		return nil, err
	}
	ar.AddMixed(&pk.G1.Alpha)
	ar.AddMixed(&delta[0])
	if _, err := bs1.MultiExp(pk.G1.B, wiresB, cfg); err != nil {
		return nil, err
	}
	bs1.AddMixed(&pk.G1.Beta)
	bs1.AddMixed(&delta[1])
	if _, err := bs2.MultiExp(pk.G2.B, wiresB, cfg); err != nil {
		return nil, err
	}
	bs2.AddMixed(&pk.G2.Beta)
	deltaS.FromAffine(&pk.G2.Delta)
	deltaS.ScalarMultiplication(&deltaS, s.BigInt(new(big.Int)))
	bs2.AddAssign(&deltaS)

	if _, err := krs.MultiExp(pk.G1.K, wires[system.GetNbPublicVariables():], cfg); err != nil {
		return nil, err
	}
	if _, err := part.MultiExp(pk.G1.Z, h[:pk.Domain.Cardinality-1], cfg); err != nil {
		return nil, err
	}
	krs.AddAssign(&part)
	krs.AddMixed(&delta[2])
	krs.AddAssign(part.ScalarMultiplication(&ar, s.BigInt(new(big.Int))))
	krs.AddAssign(part.ScalarMultiplication(&bs1, r.BigInt(new(big.Int))))

	proof := &impl.Proof{Commitments: []curve.G1Affine{}}
	proof.Ar.FromJacobian(&ar)
	proof.Bs.FromJacobian(&bs2)
	proof.Krs.FromJacobian(&krs)
	return proof, nil
}

// quotient computes h = (a*b - c) / (X^n - 1). If an equation is false, the
// division has a remainder, which is silently lost here.
func quotient(system *cs.R1CS, wires []fr.Element, d *fft.Domain) []fr.Element {
	n := int(d.Cardinality)
	a, b, c := make([]fr.Element, n), make([]fr.Element, n), make([]fr.Element, n)
	eval := func(l constraint.LinearExpression) (sum fr.Element) {
		for _, term := range l {
			var x fr.Element
			x.Mul(&system.Coefficients[term.CID], &wires[term.VID])
			sum.Add(&sum, &x)
		}
		return sum
	}
	for i, eq := range system.GetR1Cs() {
		a[i], b[i], c[i] = eval(eq.L), eval(eq.R), eval(eq.O)
	}
	for _, v := range [][]fr.Element{a, b, c} {
		d.FFTInverse(v, fft.DIF)
		d.FFT(v, fft.DIT, fft.OnCoset())
	}
	var den, one fr.Element
	one.SetOne()
	den.Exp(d.FrMultiplicativeGen, big.NewInt(int64(n)))
	den.Sub(&den, &one).Inverse(&den)
	for i := range a {
		a[i].Mul(&a[i], &b[i]).Sub(&a[i], &c[i]).Mul(&a[i], &den)
	}
	d.FFTInverse(a, fft.DIF, fft.OnCoset())
	return a
}

func without(wires []fr.Element, infinity []bool) []fr.Element {
	var out []fr.Element
	for i, w := range wires {
		if !infinity[i] {
			out = append(out, w)
		}
	}
	return out
}

// ReplacePoint multiplies one of the three points of a proof by a random
// number. The result is a valid curve point, but not the right one.
func ReplacePoint(proof groth16.Proof, which int) (groth16.Proof, error) {
	p := *proof.(*impl.Proof)
	x, err := randomScalar()
	if err != nil {
		return nil, err
	}
	switch which {
	case 0:
		p.Ar.ScalarMultiplication(&p.Ar, x)
	case 1:
		p.Bs.ScalarMultiplication(&p.Bs, x)
	default:
		p.Krs.ScalarMultiplication(&p.Krs, x)
	}
	return &p, nil
}

// Rerandomize turns a proof into a different valid proof of the same
// statement: A becomes x*A and B becomes B/x. This is a known property of
// Groth16 and does not need the secret.
func Rerandomize(proof groth16.Proof) (groth16.Proof, error) {
	p := *proof.(*impl.Proof)
	x, err := randomScalar()
	if err != nil {
		return nil, err
	}
	p.Ar.ScalarMultiplication(&p.Ar, x)
	p.Bs.ScalarMultiplication(&p.Bs, new(big.Int).ModInverse(x, fr.Modulus()))
	return &p, nil
}

func randomScalar() (*big.Int, error) {
	var x fr.Element
	for x.IsZero() || x.IsOne() {
		if _, err := x.SetRandom(); err != nil {
			return nil, err
		}
	}
	return x.BigInt(new(big.Int)), nil
}

// WeakCircuit is wrong on purpose: the nonce is a public input, but no
// equation uses it. It checks that the tests can detect such an error.
type WeakCircuit struct {
	K frontend.Variable
	C frontend.Variable `gnark:",public"`
	N frontend.Variable `gnark:",public"`
	T frontend.Variable `gnark:",public"`
}

// Define contains the condition for c and only a part of the one for t.
func (circuit *WeakCircuit) Define(api frontend.API) error {
	c, err := auth.HashInCircuit(api, 0, circuit.K)
	if err != nil {
		return err
	}
	api.AssertIsEqual(circuit.C, c)
	t, err := auth.HashInCircuit(api, 1, circuit.K)
	if err != nil {
		return err
	}
	api.AssertIsEqual(circuit.T, t)
	return nil
}

// WeakProof makes a proof for nonce n with the weak circuit and returns the
// result of checking it with nonce n and with a different nonce.
func WeakProof() (sameNonce, otherNonce error, err error) {
	field := ecc.BLS12_381.ScalarField()
	// gnark's documentation says that Compile reports an unused input as an
	// error. In v0.16.5 it does not: CheckUnconstrainedWires in
	// constraint/core.go is empty. So nothing warns about this mistake.
	ccs, err := frontend.Compile(field, r1cs.NewBuilder, &WeakCircuit{})
	if err != nil {
		return nil, nil, err
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, nil, err
	}
	k, err := auth.NewSecret()
	if err != nil {
		return nil, nil, err
	}
	assignment := &WeakCircuit{K: k, C: auth.Commit(k, 1), N: 1, T: auth.H(fr.One(), k)}
	w, err := frontend.NewWitness(assignment, field)
	if err != nil {
		return nil, nil, err
	}
	proof, err := groth16.Prove(ccs, pk, w)
	if err != nil {
		return nil, nil, err
	}
	verify := func(n int) error {
		assignment.N = n
		public, err := frontend.NewWitness(assignment, field, frontend.PublicOnly())
		if err != nil {
			return err
		}
		return groth16.Verify(proof, vk, public)
	}
	return verify(1), verify(2), nil
}
