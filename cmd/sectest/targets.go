package main

import (
	"bytes"
	"errors"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	gnark16 "github.com/consensys/gnark/backend/groth16"
	gnarkplonk "github.com/consensys/gnark/backend/plonk"

	"zkpauth/attack"
	"zkpauth/groth16"
	"zkpauth/plonk"
	ps "zkpauth/proofsystem"
)

// target holds what differs between the proof systems. The tests themselves
// are the same for all of them.
type target struct {
	system   string
	prover   ps.Prover
	verifier ps.Verifier
	value    func() []byte // a random valid value for c or t

	// T2: proves without checking the witness. c is the victim's value.
	forge func(secret, c, nonce []byte) (t, proof []byte)
	// T3: replaces one part of the proof by another valid point or value.
	parts   []string
	replace func(proof any, part int) []byte
	// T3 c: a different valid proof of the same statement, nil if not known.
	rerandomize func(proof any) []byte
	// T4 control: the circuit in which no equation uses the nonce.
	weak       func() (sameNonce, otherNonce, err error)
	weakAccept bool
	// T7: positions of the length fields, points and numbers in the encoding.
	lengths []int
	points  []field
	numbers []field
	// T7: the same number in a second, not allowed encoding.
	notReduced func(value []byte) []byte
	// T7: a second encoding of a length field, nil if there is none.
	secondLength func(proof []byte) []byte
	// The library's own parser, without the checks of this project.
	library func(proof []byte) error
}

type field struct {
	name         string
	offset, size int
}

func groth16Target() *target {
	p, v, err := groth16.QuickSetup(1)
	check(err)
	return &target{
		system: groth16.Name, prover: p, verifier: v, value: random, notReduced: plusFieldSize,
		forge: func(secret, c, nonce []byte) (t, proof []byte) {
			s, w := must2(p.Witness(secret, must(p.Commit(secret)), nonce))
			victim := element(c)
			return s.T, must(groth16.Encode(must(attack.ProveWithoutCheck(p, w, &victim, nil))))
		},
		parts: []string{"point A", "point B", "point C"},
		replace: func(proof any, part int) []byte {
			return must(groth16.Encode(must(attack.ReplacePoint(proof.(gnark16.Proof), part))))
		},
		rerandomize: func(proof any) []byte {
			return must(groth16.Encode(must(attack.Rerandomize(proof.(gnark16.Proof)))))
		},
		weak: attack.WeakProof, weakAccept: true,
		lengths: []int{192},
		points:  []field{{"point A", 0, 48}, {"point B", 48, 96}, {"point C", 144, 48}},
		library: func(b []byte) error {
			_, err := gnark16.NewProof(ecc.BLS12_381).ReadFrom(bytes.NewReader(b))
			return err
		},
	}
}

func plonkTarget() *target {
	p, v, err := plonk.QuickSetup(1)
	check(err)
	t := &target{
		system: plonk.Name, prover: p, verifier: v, value: random, notReduced: plusFieldSize,
		forge: func(secret, c, nonce []byte) (t, proof []byte) {
			s, w := must2(p.Witness(secret, c, nonce))
			return s.T, must(plonk.Encode(must(attack.ProvePlonkWithoutCheck(p, w))))
		},
		parts: attack.PlonkParts,
		replace: func(proof any, part int) []byte {
			return must(plonk.Encode(must(attack.ReplacePlonkPart(proof.(gnarkplonk.Proof), part))))
		},
		weak:    attack.WeakPlonkProof,
		lengths: []int{plonk.ValuesLengthAt, plonk.ExtensionLengthAt},
		library: func(b []byte) error {
			_, err := gnarkplonk.NewProof(ecc.BLS12_381).ReadFrom(bytes.NewReader(b))
			return err
		},
	}
	// Eight points, a length field, six values, one point, one value.
	offset := 0
	for i, name := range t.parts {
		if i == 8 {
			offset += 4
		}
		if name[:5] == "point" {
			t.points = append(t.points, field{name, offset, 48})
			offset += 48
		} else {
			t.numbers = append(t.numbers, field{name, offset, fr.Bytes})
			offset += fr.Bytes
		}
	}
	if offset != plonk.ExtensionLengthAt {
		check(errors.New("the list of parts does not match the encoding"))
	}
	return t
}
