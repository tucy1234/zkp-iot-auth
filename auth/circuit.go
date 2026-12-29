package auth

import (
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash"
	"github.com/consensys/gnark/std/permutation/poseidon2"
)

// Circuit is the statement written as equations. Groth16 and PLONK both use it.
type Circuit struct {
	M int `gnark:"-"` // number of repetitions, fixed when the circuit is compiled

	K frontend.Variable // secret witness

	C frontend.Variable `gnark:",public"`
	N frontend.Variable `gnark:",public"`
	T frontend.Variable `gnark:",public"`
}

// Define lists the conditions that a valid proof must satisfy.
func (circuit *Circuit) Define(api frontend.API) error {
	// Condition 1: c = H(0, k), repeated M times
	u := circuit.K
	for range circuit.M {
		var err error
		u, err = HashInCircuit(api, labelCommit, u)
		if err != nil {
			return err
		}
	}
	api.AssertIsEqual(circuit.C, u)

	// Condition 2: t = H(1, k, n)
	t, err := HashInCircuit(api, labelTag, circuit.K, circuit.N)
	if err != nil {
		return err
	}
	api.AssertIsEqual(circuit.T, t)

	return nil
}

// HashInCircuit is the same function as H, but it creates constraints
// instead of computing a value.
func HashInCircuit(api frontend.API, inputs ...frontend.Variable) (frontend.Variable, error) {
	p, err := poseidon2.NewPoseidon2FromParameters(api, hashWidth, hashFullRounds, hashPartialRounds)
	if err != nil {
		return nil, err
	}
	h := hash.NewMerkleDamgardHasher(api, p, 0)
	h.Write(inputs...)
	return h.Sum(), nil
}

// FullWitness contains the secret and the public values. Only the device can build it.
func FullWitness(k fr.Element, s Statement) (witness.Witness, error) {
	return frontend.NewWitness(&Circuit{K: k, C: s.C, N: s.N, T: s.T}, ecc.BLS12_381.ScalarField())
}

// PublicWitness contains only the public values. The gateway builds it.
func PublicWitness(s Statement) (witness.Witness, error) {
	return frontend.NewWitness(&Circuit{C: s.C, N: s.N, T: s.T}, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
}
