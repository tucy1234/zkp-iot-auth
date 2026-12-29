// Package proofsystem is the common interface of the three proof systems.
// The gateway, the device, the security tests and the measurements use only
// this interface, so they are the same for Groth16, PLONK and the STARK.
//
// All public values are byte strings, because the systems use different fields.
package proofsystem

import (
	"errors"
	"fmt"
)

// The errors tell which part rejected the input.
var (
	ErrProver = errors.New("prover")   // the secret does not satisfy the statement
	ErrParse  = errors.New("parser")   // the bytes are not a well-formed answer
	ErrVerify = errors.New("verifier") // the proof is wrong for this statement
)

// NonceSize is the length of a nonce in bytes (128 bits).
const NonceSize = 16

// Statement holds the public values of one session.
type Statement struct {
	C []byte // registered value of the device
	N []byte // nonce chosen by the gateway
	T []byte // answer of the device
}

// Prover contains what the device needs.
type Prover interface {
	// NewSecret returns a random secret k.
	NewSecret() ([]byte, error)
	// Commit computes the registered value c from k.
	Commit(secret []byte) ([]byte, error)
	// Witness computes the answer t and prepares the input of Prove.
	Witness(secret, c, nonce []byte) (Statement, any, error)
	// Prove creates a proof. It returns ErrProver for a wrong secret.
	Prove(witness any) (any, error)
	// Serialize encodes a proof as bytes.
	Serialize(proof any) ([]byte, error)
}

// Verifier contains what the gateway needs.
type Verifier interface {
	// Parse checks the encoding of t and of the proof and decodes the proof.
	Parse(t, proof []byte) (any, error)
	// Verify returns nil only if the proof is valid for the statement.
	Verify(s Statement, proof any) error
}

// Answer is what the device sends back for a nonce.
type Answer struct {
	T     []byte
	Proof []byte
}

// Respond runs all prover steps for one nonce.
func Respond(p Prover, secret, c, nonce []byte) (Answer, error) {
	s, w, err := p.Witness(secret, c, nonce)
	if err != nil {
		return Answer{}, err
	}
	proof, err := p.Prove(w)
	if err != nil {
		return Answer{}, err
	}
	b, err := p.Serialize(proof)
	if err != nil {
		return Answer{}, err
	}
	return Answer{T: s.T, Proof: b}, nil
}

// Check runs all verifier steps, without any session check.
func Check(v Verifier, s Statement, proof []byte) error {
	p, err := v.Parse(s.T, proof)
	if err != nil {
		return err
	}
	return v.Verify(s, p)
}

// Component names the part that decided, for the test records.
func Component(err error) string {
	for _, e := range []error{ErrProver, ErrParse, ErrVerify} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	if err != nil {
		return fmt.Sprintf("other: %v", err)
	}
	return "all checks"
}
