//go:build !stark

// Package stark is the zk-STARK. This program was built without it, because it
// needs the compiled Rust library. The Docker image contains it.
package stark

import (
	"errors"

	ps "zkpauth/proofsystem"
)

// Available tells whether this program contains the STARK.
const Available = false

var errMissing = errors.New(
	"this program was built without the STARK, which needs Rust; use the Docker image (see README.md)")

type (
	// Prover is empty here.
	Prover struct {
		M int
		ps.Prover
	}
	// Verifier is empty here.
	Verifier struct {
		M int
		ps.Verifier
	}
)

// New always fails here.
func New(int) (*Prover, *Verifier, error) { return nil, nil, errMissing }

// Size always fails here.
func Size(int) (rows, columns, constraints int, err error) { return 0, 0, 0, errMissing }

// Solve always fails here.
func (p *Prover) Solve(any) error { return errMissing }
