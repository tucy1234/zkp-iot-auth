//go:build stark

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"

	"zkpauth/stark"
)

func starkTarget() *target {
	p, v, err := stark.New(1)
	check(err)
	t := &target{
		system: stark.Name, prover: p, verifier: v,
		value: func() []byte { return must(p.Commit(must(p.NewSecret()))) },
		notReduced: func(value []byte) []byte {
			const fieldSize = 0x7f000001 // KoalaBear, every number has 4 bytes
			x := bytes.Clone(value)
			binary.LittleEndian.PutUint32(x, binary.LittleEndian.Uint32(x)+fieldSize)
			return x
		},
		forge: func(secret, c, nonce []byte) (t, proof []byte) {
			s, w := must2(p.Witness(secret, c, nonce))
			return s.T, must(p.Serialize(must(p.ProveWithoutCheck(w))))
		},
		parts: stark.Parts(),
		replace: func(proof any, part int) []byte {
			return must(stark.ReplacePart(must(p.Serialize(proof)), part))
		},
		weak: weakStark,
		// A proof starts with three commitments (a length of 1 byte and a hash
		// of 32 bytes, the third with one more byte), then the length of the
		// first list in 2 bytes, then its numbers.
		lengths: []int{0, 100},
		numbers: []field{{"table value at zeta", 102, 4}},
		secondLength: func(proof []byte) []byte {
			// The length 1 as 0x81 0x00 instead of 0x01.
			return slices.Concat([]byte{0x81, 0}, proof[1:])
		},
		library: func([]byte) error { return errors.New("not available for the STARK") },
	}
	// Check the positions with a proof in which only this number was replaced.
	_, w := must2(p.Witness(must(p.NewSecret()), t.value(), newNonce()))
	good := must(p.Serialize(must(p.ProveWithoutCheck(w))))
	changed := must(stark.ReplacePart(good, slices.Index(t.parts, "table value at zeta")))
	if good[0] != 1 || !bytes.Equal(good[:102], changed[:102]) || bytes.Equal(good[102:106], changed[102:106]) {
		check(errors.New("the positions do not match the encoding"))
	}
	return t
}

// weakStark does the same as attack.WeakProof with the STARK.
func weakStark() (sameNonce, otherNonce, err error) {
	p, v := stark.Weak()
	k, err := p.NewSecret()
	if err != nil {
		return nil, nil, err
	}
	c, err := p.Commit(k)
	if err != nil {
		return nil, nil, err
	}
	s, w, err := p.Witness(k, c, newNonce())
	if err != nil {
		return nil, nil, err
	}
	proof, err := p.Prove(w)
	if err != nil {
		return nil, nil, err
	}
	same := v.Verify(s, proof)
	s.N = newNonce()
	return same, v.Verify(s, proof), nil
}
