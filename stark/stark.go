//go:build stark

// Package stark connects the zk-STARK, which is written in Rust with Plonky3
// (folder rust), to the common interface in package proofsystem.
//
// It needs the compiled Rust library. The Docker image contains it. To build
// the Go programs with it by hand, use -tags stark. Without this tag, they work
// as before, but only with Groth16 and PLONK.
package stark

/*
#cgo LDFLAGS: -L${SRCDIR}/rust/target/release -lzkpauth_stark -lm -ldl -lpthread
#include "stark.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	ps "zkpauth/proofsystem"
)

// Available tells whether this program contains the STARK.
const Available = true

const valueSize = 32

// Prover is the device side. There is no key, only the size of the statement.
type Prover struct {
	M    int
	weak bool // only for security test T4
}

// Verifier is the gateway side.
type Verifier struct {
	M    int
	weak bool
}

var (
	_ ps.Prover   = (*Prover)(nil)
	_ ps.Verifier = (*Verifier)(nil)
)

// proof points to a proof that Rust owns. Go frees it when it is not used any more.
type proof struct{ p *C.stark_proof }

func newProof(p *C.stark_proof) *proof {
	q := &proof{p}
	runtime.AddCleanup(q, func(p *C.stark_proof) { C.stark_free_proof(p) }, p)
	return q
}

// witness is everything that the prover needs.
type witness struct {
	secret []byte
	ps.Statement
}

// NewSecret returns a uniformly random secret k.
func (p *Prover) NewSecret() ([]byte, error) {
	k := make([]byte, valueSize)
	return k, result(C.stark_new_secret(ptr(k)), "secret")
}

// Commit computes the registered value c.
func (p *Prover) Commit(secret []byte) ([]byte, error) {
	if len(secret) != valueSize {
		return nil, errors.New("secret: wrong length")
	}
	c := make([]byte, valueSize)
	return c, result(C.stark_commit(ptr(secret), C.size_t(p.M), ptr(c)), "secret")
}

// Witness computes t and puts k, c, n and t together for the prover.
func (p *Prover) Witness(secret, c, nonce []byte) (ps.Statement, any, error) {
	if len(secret) != valueSize || len(nonce) != ps.NonceSize {
		return ps.Statement{}, nil, errors.New("wrong length of the secret or the nonce")
	}
	if err := checkValue(c); err != nil {
		return ps.Statement{}, nil, fmt.Errorf("c: %w", err)
	}
	t := make([]byte, valueSize)
	if err := result(C.stark_tag(ptr(secret), ptr(nonce), ptr(t)), "secret"); err != nil {
		return ps.Statement{}, nil, err
	}
	s := ps.Statement{C: c, N: nonce, T: t}
	return s, &witness{secret, s}, nil
}

// Solve computes the table of all intermediate values. Prove does this too;
// the separate function exists only to measure how long it takes.
func (p *Prover) Solve(w any) error {
	x := w.(*witness)
	return result(C.stark_solve(ptr(x.secret), ptr(x.N), C.size_t(p.M), C.bool(p.weak)), "table")
}

// Prove creates the proof. It first checks that the witness is correct.
func (p *Prover) Prove(w any) (any, error) { return p.prove(w, false) }

func (p *Prover) prove(w any, unchecked bool) (any, error) {
	x := w.(*witness)
	var out *C.stark_proof
	code := C.stark_prove(ptr(x.secret), ptr(x.C), ptr(x.N), ptr(x.T),
		C.size_t(p.M), C.bool(p.weak), C.bool(unchecked), &out)
	if code == C.STARK_REJECTED {
		return nil, fmt.Errorf("%w: the witness does not satisfy the statement", ps.ErrProver)
	}
	if err := result(code, "prove"); err != nil {
		return nil, err
	}
	return newProof(out), nil
}

// Serialize encodes the proof.
func (p *Prover) Serialize(q any) ([]byte, error) {
	var out C.stark_bytes
	code := C.stark_encode(q.(*proof).p, &out)
	runtime.KeepAlive(q)
	return take(out), result(code, "encode")
}

// Parse accepts exactly one encoding for t and for each proof.
func (v *Verifier) Parse(t, b []byte) (any, error) {
	if err := checkValue(t); err != nil {
		return nil, fmt.Errorf("%w: t: %v", ps.ErrParse, err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty proof", ps.ErrParse)
	}
	var out *C.stark_proof
	code := C.stark_parse(ptr(b), C.size_t(len(b)), &out)
	if code == C.STARK_REJECTED {
		return nil, fmt.Errorf("%w: not the standard encoding of a proof", ps.ErrParse)
	}
	if err := result(code, "parse"); err != nil {
		return nil, err
	}
	return newProof(out), nil
}

// Verify checks the proof against the public values.
func (v *Verifier) Verify(s ps.Statement, q any) error {
	if checkValue(s.C) != nil || checkValue(s.T) != nil || len(s.N) != ps.NonceSize {
		return fmt.Errorf("%w: malformed public value", ps.ErrVerify)
	}
	code := C.stark_verify(ptr(s.C), ptr(s.N), ptr(s.T), C.size_t(v.M), C.bool(v.weak), q.(*proof).p)
	runtime.KeepAlive(q)
	if code == C.STARK_REJECTED {
		return fmt.Errorf("%w: the proof is not valid", ps.ErrVerify)
	}
	return result(code, "verify")
}

// New returns both sides for m. A STARK has no secret setup.
func New(m int) (*Prover, *Verifier, error) {
	if m < 1 || m > 1<<20 {
		return nil, nil, fmt.Errorf("m must be between 1 and 2^20, got %d", m)
	}
	return &Prover{M: m}, &Verifier{M: m}, nil
}

// Size returns the rows and columns of the table and the equations per row.
func Size(m int) (rows, columns, constraints int, err error) {
	var out [3]C.size_t
	err = result(C.stark_size(C.size_t(m), &out[0]), "size")
	return int(out[0]), int(out[1]), int(out[2]), err
}

func checkValue(b []byte) error {
	if len(b) != valueSize {
		return errors.New("wrong length")
	}
	return result(C.stark_check_value(ptr(b)), "value")
}

func ptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(&b[0])) }

// take copies bytes from Rust and frees them.
func take(b C.stark_bytes) []byte {
	out := C.GoBytes(unsafe.Pointer(b.data), C.int(b.len))
	C.stark_free_bytes(b)
	return out
}

func result(code C.int32_t, what string) error {
	switch code {
	case C.STARK_OK:
		return nil
	case C.STARK_REJECTED:
		return fmt.Errorf("%s: not valid", what)
	}
	return fmt.Errorf("%s: the Rust library failed", what) // a caught panic
}

// The functions below are only for the security tests.

// ProveWithoutCheck imitates an attacker who removed the check of the witness.
// The statement may contain any c, also one that does not belong to the secret.
func (p *Prover) ProveWithoutCheck(w any) (any, error) { return p.prove(w, true) }

// Parts lists the parts of a proof that ReplacePart can change.
func Parts() (names []string) {
	for i := 0; ; i++ {
		var out C.stark_bytes
		if C.stark_attack_part(C.size_t(i), &out) != C.STARK_OK {
			return names
		}
		names = append(names, string(take(out)))
	}
}

// ReplacePart replaces one part of an encoded proof by a random value.
func ReplacePart(b []byte, part int) ([]byte, error) {
	var out C.stark_bytes
	code := C.stark_attack_replace(ptr(b), C.size_t(len(b)), C.size_t(part), &out)
	return take(out), result(code, "replace")
}

// Weak returns a version that is wrong on purpose: no equation uses the nonce.
func Weak() (*Prover, *Verifier) { return &Prover{M: 1, weak: true}, &Verifier{M: 1, weak: true} }
