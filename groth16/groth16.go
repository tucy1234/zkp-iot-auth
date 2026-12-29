// Package groth16 connects the Groth16 implementation of gnark to the common
// interface in package proofsystem.
package groth16

import (
	"bytes"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"

	"zkpauth/auth"
	ps "zkpauth/proofsystem"
)

// ProofSize is the length of an encoded proof. The proof itself has three
// curve points (48 + 96 + 48 = 192 bytes). gnark adds 52 bytes for an
// extension that this circuit does not use.
const ProofSize = 244

// Prover is the device side.
type Prover struct {
	M           int
	Constraints constraint.ConstraintSystem // the compiled circuit
	Key         groth16.ProvingKey
}

// Verifier is the gateway side.
type Verifier struct {
	Key groth16.VerifyingKey
}

var (
	_ ps.Prover   = (*Prover)(nil)
	_ ps.Verifier = (*Verifier)(nil)
)

// Compile turns the circuit into a list of equations (R1CS).
func Compile(m int) (constraint.ConstraintSystem, error) {
	if m < 1 {
		return nil, fmt.Errorf("m must be at least 1, got %d", m)
	}
	return frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &auth.Circuit{M: m})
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
func (p *Prover) Prove(w any) (any, error) {
	proof, err := groth16.Prove(p.Constraints, p.Key, w.(witness.Witness))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ps.ErrProver, err)
	}
	return proof, nil
}

// Serialize encodes the proof with compressed curve points.
func (p *Prover) Serialize(proof any) ([]byte, error) { return Encode(proof.(groth16.Proof)) }

// Encode returns the bytes of a proof.
func Encode(proof groth16.Proof) ([]byte, error) {
	var buf bytes.Buffer
	_, err := proof.WriteTo(&buf)
	return buf.Bytes(), err
}

// Parse accepts exactly one encoding for t and for each proof.
func (v *Verifier) Parse(t, b []byte) (any, error) {
	if _, err := decode(t); err != nil {
		return nil, fmt.Errorf("%w: t: %v", ps.ErrParse, err)
	}
	// The length is checked before gnark reads the bytes. Otherwise a false
	// length field inside the proof makes the library reserve a lot of memory.
	if len(b) != ProofSize || !bytes.Equal(b[192:196], []byte{0, 0, 0, 0}) {
		return nil, fmt.Errorf("%w: wrong proof length or format", ps.ErrParse)
	}
	proof := groth16.NewProof(ecc.BLS12_381)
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
	if err := groth16.Verify(proof.(groth16.Proof), v.Key, w); err != nil {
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
