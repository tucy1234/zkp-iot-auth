package attack

import (
	"slices"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/plonk"
	impl "github.com/consensys/gnark/backend/plonk/bls12-381"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"zkpauth/auth"
	pk "zkpauth/plonk"
)

// ProvePlonkWithoutCheck runs gnark's PLONK prover after removing the only
// place where it checks the witness. The gates stay the same, so the proof is
// for the right circuit, but some gates may be false.
func ProvePlonkWithoutCheck(p *pk.Prover, w any) (plonk.Proof, error) {
	ccs, err := pk.Compile(p.M) // a copy that the attacker may change
	if err != nil {
		return nil, err
	}
	system := ccs.(*cs.SparseR1CS)
	system.Blueprints = slices.Clone(system.Blueprints)
	for i, b := range system.Blueprints {
		if g, ok := b.(gate); ok {
			system.Blueprints[i] = uncheckedGate{g}
		}
	}
	cheater := &pk.Prover{M: p.M, Constraints: system, Key: p.Key}
	return result[plonk.Proof](cheater.Prove(w))
}

func result[T any](v any, err error) (T, error) {
	if err != nil {
		var zero T
		return zero, err
	}
	return v.(T), nil
}

// gate is the part of gnark that computes the wires of a gate. If all wires
// are already known, it checks the equation instead.
type gate interface {
	constraint.BlueprintSparseR1C
	constraint.BlueprintSolvable[constraint.U64]
}

// uncheckedGate ignores a false equation.
type uncheckedGate struct{ gate }

func (g uncheckedGate) Solve(s constraint.Solver[constraint.U64], inst constraint.Instruction) error {
	var c constraint.SparseR1C
	g.DecompressSparseR1C(&c, inst)
	known := s.IsSolved(c.XA) && s.IsSolved(c.XB) && s.IsSolved(c.XC)
	if err := g.gate.Solve(s, inst); err != nil && !known {
		return err
	}
	return nil
}

// PlonkParts names the points and the claimed values of a PLONK proof, in the
// order of the encoding.
var PlonkParts = []string{
	"point [a]", "point [b]", "point [c]", "point [z]", "point [t1]", "point [t2]", "point [t3]", "point [W]",
	"value r(zeta)", "value a(zeta)", "value b(zeta)", "value c(zeta)", "value s1(zeta)", "value s2(zeta)",
	"point [W']", "value z(omega*zeta)",
}

// ReplacePlonkPart multiplies one point or value of a proof by a random
// number. The result is a valid point or number, but not the right one.
func ReplacePlonkPart(proof plonk.Proof, which int) (plonk.Proof, error) {
	p := *proof.(*impl.Proof)
	p.BatchedProof.ClaimedValues = slices.Clone(p.BatchedProof.ClaimedValues)
	x, err := randomScalar()
	if err != nil {
		return nil, err
	}
	var y fr.Element
	y.SetBigInt(x)
	points := []*curve.G1Affine{&p.LRO[0], &p.LRO[1], &p.LRO[2], &p.Z, &p.H[0], &p.H[1], &p.H[2], &p.BatchedProof.H}
	switch v := p.BatchedProof.ClaimedValues; {
	case which < 8:
		points[which].ScalarMultiplication(points[which], x)
	case which < 14:
		v[which-8].Mul(&v[which-8], &y)
	case which == 14:
		p.ZShiftedOpening.H.ScalarMultiplication(&p.ZShiftedOpening.H, x)
	default:
		p.ZShiftedOpening.ClaimedValue.Mul(&p.ZShiftedOpening.ClaimedValue, &y)
	}
	return &p, nil
}

// WeakPlonkProof does the same as WeakProof with PLONK.
func WeakPlonkProof() (sameNonce, otherNonce error, err error) {
	field := ecc.BLS12_381.ScalarField()
	ccs, err := frontend.Compile(field, scs.NewBuilder, &WeakCircuit{})
	if err != nil {
		return nil, nil, err
	}
	key, vk, err := pk.QuickKeys(ccs)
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
	proof, err := plonk.Prove(ccs, key, w)
	if err != nil {
		return nil, nil, err
	}
	verify := func(n int) error {
		assignment.N = n
		public, err := frontend.NewWitness(assignment, field, frontend.PublicOnly())
		if err != nil {
			return err
		}
		return plonk.Verify(proof, vk, public)
	}
	return verify(1), verify(2), nil
}
