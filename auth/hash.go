// Package auth defines the statement that Groth16 and PLONK prove:
//
//	c = H(0, k)      the device knows the secret behind its registered value
//	t = H(1, k, n)   the answer belongs to the nonce of this session
//
// k is secret. c, n and t are public.
//
// To study larger statements, the first line can be repeated m times:
// u_1 = H(0, k), u_2 = H(0, u_1), ..., c = u_m. The normal case is m = 1.
package auth

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/poseidon2"
	gchash "github.com/consensys/gnark-crypto/hash"
)

// Poseidon2 settings. The round numbers are those of the reference
// implementation (HorizenLabs/poseidon2) for BLS12-381 with width 2.
// gnark's own default is 6 and 50, which is below these numbers.
const (
	hashWidth         = 2
	hashFullRounds    = 8
	hashPartialRounds = 56
)

// Labels that separate the two uses of H.
const (
	labelCommit = 0
	labelTag    = 1
)

var compressor = poseidon2.NewCompressor(
	poseidon2.NewPermutation(hashWidth, hashFullRounds, hashPartialRounds))

// H hashes a list of field elements with Poseidon2.
func H(inputs ...fr.Element) fr.Element {
	h := gchash.NewMerkleDamgardElement(compressor, fr.Element{})
	h.WriteElements(inputs...)
	return h.SumDigest()
}

// Statement holds the public values of one session.
type Statement struct {
	C fr.Element // registered value of the device
	N fr.Element // nonce chosen by the gateway
	T fr.Element // answer of the device
}

// NewSecret returns a uniformly random secret k.
func NewSecret() (k fr.Element, err error) {
	_, err = k.SetRandom()
	return k, err
}

// Commit computes c. The device sends it once, at registration.
func Commit(k fr.Element, m int) fr.Element {
	u := k
	for range m {
		u = H(fr.NewElement(labelCommit), u)
	}
	return u
}

// Tag computes t = H(1, k, n). The device computes it in every session.
func Tag(k, n fr.Element) fr.Element {
	return H(fr.NewElement(labelTag), k, n)
}
