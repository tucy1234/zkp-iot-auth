package groth16

import (
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
)

// SetupReport describes a finished ceremony.
type SetupReport struct {
	Participants int
	Constraints  int
	DomainSize   uint64
	Phase1       time.Duration // general part, reusable for circuits up to DomainSize
	Phase2       time.Duration // part for this circuit only
	Beacon1      []byte
	Beacon2      []byte
}

// Setup runs both phases of the Groth16 ceremony.
//
// In each phase, every participant mixes a new random secret into the
// parameters and then forgets it. The result is safe if at least one of them
// really forgets. Each contribution carries a proof, and all proofs are checked
// before the keys are created.
//
// Here all participants run in one program, so this shows and measures the
// ceremony but does not give the trust of a real one. The final random values
// (beacons) should come from a public source; here they are local.
//
// If save is not nil, it receives every contribution (the transcript).
func Setup(m, participants int, save func(name string, data io.WriterTo) error) (*Prover, *Verifier, *SetupReport, error) {
	if participants < 1 {
		return nil, nil, nil, fmt.Errorf("the ceremony needs at least one participant")
	}
	if save == nil {
		save = func(string, io.WriterTo) error { return nil }
	}
	ccs, err := Compile(m)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("compile: %w", err)
	}
	r := &SetupReport{
		Participants: participants,
		Constraints:  ccs.GetNbConstraints(),
		DomainSize:   ecc.NextPowerOfTwo(uint64(ccs.GetNbConstraints())),
	}

	// Phase 1: does not depend on the circuit, only on its maximum size.
	start := time.Now()
	p1 := mpcsetup.NewPhase1(r.DomainSize)
	var list1 []*mpcsetup.Phase1
	for i := range participants {
		p1.Contribute()
		c := new(mpcsetup.Phase1)
		if err := clone(p1, c); err != nil {
			return nil, nil, nil, err
		}
		list1 = append(list1, c)
		if err := save(fmt.Sprintf("phase1_%d.bin", i+1), c); err != nil {
			return nil, nil, nil, err
		}
	}
	if r.Beacon1, err = beacon(); err != nil {
		return nil, nil, nil, err
	}
	commons, err := mpcsetup.VerifyPhase1(r.DomainSize, r.Beacon1, list1...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("phase 1: %w", err)
	}
	r.Phase1 = time.Since(start)

	// Phase 2: belongs to this circuit. A changed circuit needs a new phase 2.
	start = time.Now()
	r1cs := ccs.(*cs.R1CS)
	var p2 mpcsetup.Phase2
	p2.Initialize(r1cs, &commons)
	var list2 []*mpcsetup.Phase2
	for i := range participants {
		p2.Contribute()
		c := new(mpcsetup.Phase2)
		if err := clone(&p2, c); err != nil {
			return nil, nil, nil, err
		}
		list2 = append(list2, c)
		if err := save(fmt.Sprintf("phase2_%d.bin", i+1), c); err != nil {
			return nil, nil, nil, err
		}
	}
	if r.Beacon2, err = beacon(); err != nil {
		return nil, nil, nil, err
	}
	pk, vk, err := mpcsetup.VerifyPhase2(r1cs, &commons, r.Beacon2, list2...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("phase 2: %w", err)
	}
	r.Phase2 = time.Since(start)

	return &Prover{M: m, Constraints: ccs, Key: pk}, &Verifier{Key: vk}, r, nil
}

// QuickSetup creates the keys in one step with a single party. It is only for
// unit tests and for demonstrations.
func QuickSetup(m int) (*Prover, *Verifier, error) {
	ccs, err := Compile(m)
	if err != nil {
		return nil, nil, fmt.Errorf("compile: %w", err)
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, nil, fmt.Errorf("setup: %w", err)
	}
	return &Prover{M: m, Constraints: ccs, Key: pk}, &Verifier{Key: vk}, nil
}

// clone copies a contribution by writing and reading it, as if it were sent
// over the network. Reading also checks that all points are valid.
func clone(from io.WriterTo, to io.ReaderFrom) error {
	pr, pw := io.Pipe()
	go func() {
		_, err := from.WriteTo(pw)
		pw.CloseWithError(err)
	}()
	_, err := to.ReadFrom(pr)
	pr.CloseWithError(err)
	return err
}

func beacon() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}
