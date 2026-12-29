// Package plonk connects the PLONK implementation of gnark to the common
// interface in package proofsystem. It has the same structure as package
// groth16 and uses the same circuit.
package plonk

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"

	"zkpauth/auth"
	ps "zkpauth/proofsystem"
)

// An encoded proof has nine curve points (48 bytes each) and seven field
// elements (32 bytes each), together 656 bytes. gnark adds two length fields
// of 4 bytes, which always have the same content for this circuit.
const (
	ProofSize         = 664
	ValuesLengthAt    = 384 // number of claimed values, always 6
	ExtensionLengthAt = 660 // number of extra commitments, always 0
)

// Prover is the device side.
type Prover struct {
	M           int
	Constraints constraint.ConstraintSystem // the compiled circuit
	Key         plonk.ProvingKey
}

// Verifier is the gateway side.
type Verifier struct {
	Key plonk.VerifyingKey
}

var (
	_ ps.Prover   = (*Prover)(nil)
	_ ps.Verifier = (*Verifier)(nil)
)

// Compile turns the circuit into PLONK gates. Each gate has the form
// qL*a + qR*b + qO*c + qM*a*b + qC = 0. Therefore the same circuit needs a
// different number of constraints than in Groth16.
func Compile(m int) (constraint.ConstraintSystem, error) {
	if m < 1 {
		return nil, fmt.Errorf("m must be at least 1, got %d", m)
	}
	return frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, &auth.Circuit{M: m})
}

// NewSecret returns a uniformly random secret k.
func (p *Prover) NewSecret() ([]byte, error) {
	k, err := auth.NewSecret()
	return encode(k), err
}

// Commit computes the registered value c.
func (p *Prover) Commit(secret []byte) ([]byte, error) {
	k, err := decode(secret)
	if err != nil {
		return nil, fmt.Errorf("secret: %w", err)
	}
	return encode(auth.Commit(k, p.M)), nil
}

// Witness computes t and puts k, c, n and t together for the prover.
func (p *Prover) Witness(secret, c, nonce []byte) (ps.Statement, any, error) {
	k, err := decode(secret)
	if err != nil {
		return ps.Statement{}, nil, fmt.Errorf("secret: %w", err)
	}
	cc, err := decode(c)
	if err != nil {
		return ps.Statement{}, nil, fmt.Errorf("c: %w", err)
	}
	n, err := decodeNonce(nonce)
	if err != nil {
		return ps.Statement{}, nil, err
	}
	t := auth.Tag(k, n)
	w, err := auth.FullWitness(k, auth.Statement{C: cc, N: n, T: t})
	if err != nil {
		return ps.Statement{}, nil, err
	}
	return ps.Statement{C: c, N: nonce, T: encode(t)}, w, nil
}

// Solve computes all intermediate values of the circuit. Prove does this too;
// the separate function exists only to measure how long it takes.
func (p *Prover) Solve(w any) error {
	_, err := p.Constraints.Solve(w.(witness.Witness))
	return err
}

// Prove creates the proof. gnark first checks that the witness is correct.
//
// By default, gnark does not hide the three parts of the quotient polynomial
// with random values. The option turns this on, so that the proof is fully
// zero-knowledge.
func (p *Prover) Prove(w any) (any, error) {
	proof, err := plonk.Prove(p.Constraints, p.Key, w.(witness.Witness), backend.WithStatisticalZeroKnowledge())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ps.ErrProver, err)
	}
	return proof, nil
}

// Serialize encodes the proof with compressed curve points.
func (p *Prover) Serialize(proof any) ([]byte, error) { return Encode(proof.(plonk.Proof)) }

// Encode returns the bytes of a proof.
func Encode(proof plonk.Proof) ([]byte, error) {
	var buf bytes.Buffer
	_, err := proof.WriteTo(&buf)
	return buf.Bytes(), err
}

// Parse accepts exactly one encoding for t and for each proof.
func (v *Verifier) Parse(t, b []byte) (any, error) {
	if _, err := decode(t); err != nil {
		return nil, fmt.Errorf("%w: t: %v", ps.ErrParse, err)
	}
	// Both length fields are checked before gnark reads the bytes. Otherwise a
	// false second one makes the library reserve a lot of memory.
	if len(b) != ProofSize ||
		!bytes.Equal(b[ValuesLengthAt:ValuesLengthAt+4], []byte{0, 0, 0, 6}) ||
		!bytes.Equal(b[ExtensionLengthAt:], []byte{0, 0, 0, 0}) {
		return nil, fmt.Errorf("%w: wrong proof length or format", ps.ErrParse)
	}
	proof := plonk.NewProof(ecc.BLS12_381)
	if _, err := proof.ReadFrom(bytes.NewReader(b)); err != nil {
		return nil, fmt.Errorf("%w: %v", ps.ErrParse, err)
	}
	again, err := Encode(proof)
	if err != nil || !bytes.Equal(again, b) {
		return nil, fmt.Errorf("%w: not the standard encoding", ps.ErrParse)
	}
	return proof, nil
}

// Verify checks the proof against the public values.
func (v *Verifier) Verify(s ps.Statement, proof any) error {
	var st auth.Statement
	var err error
	if st.C, err = decode(s.C); err != nil {
		return fmt.Errorf("%w: c: %v", ps.ErrVerify, err)
	}
	if st.N, err = decodeNonce(s.N); err != nil {
		return fmt.Errorf("%w: %v", ps.ErrVerify, err)
	}
	if st.T, err = decode(s.T); err != nil {
		return fmt.Errorf("%w: t: %v", ps.ErrVerify, err)
	}
	w, err := auth.PublicWitness(st)
	if err != nil {
		return fmt.Errorf("%w: %v", ps.ErrVerify, err)
	}
	if err := plonk.Verify(proof.(plonk.Proof), v.Key, w); err != nil {
		return fmt.Errorf("%w: %v", ps.ErrVerify, err)
	}
	return nil
}

func encode(x fr.Element) []byte { b := x.Bytes(); return b[:] }

// decode reads a field element. It rejects numbers that are not smaller than
// the field size, so that every value has only one encoding.
func decode(b []byte) (x fr.Element, err error) {
	if len(b) != fr.Bytes || new(big.Int).SetBytes(b).Cmp(fr.Modulus()) >= 0 {
		return x, fmt.Errorf("not a valid field element")
	}
	x.SetBytes(b)
	return x, nil
}

func decodeNonce(b []byte) (n fr.Element, err error) {
	if len(b) != ps.NonceSize {
		return n, fmt.Errorf("the nonce must have %d bytes", ps.NonceSize)
	}
	n.SetBytes(b)
	return n, nil
}
