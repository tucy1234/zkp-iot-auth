package plonk

import (
	"crypto/rand"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
)

// SetupReport describes a finished setup.
type SetupReport struct {
	Participants  int
	Constraints   int
	DomainSize    uint64
	Universal     time.Duration // ceremony, reusable for every circuit up to DomainSize
	Preprocessing time.Duration // keys for this circuit, without any secret
	Beacon        []byte
}

// Setup runs the universal ceremony and then creates the keys of the circuit.
//
// This is the main difference to Groth16: only the first part has secrets. A
// changed circuit of the same size needs only the second part, which everybody
// can repeat and check.
//
// In the ceremony, every participant mixes a new random secret into the
// parameters and then forgets it. The result is safe if at least one of them
// really forgets. Each contribution carries a proof, which is checked.
//
// Here all participants run in one program, so this shows and measures the
// ceremony but does not give the trust of a real one. The final random value
// (beacon) should come from a public source; here it is local.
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
	points, domain := plonk.SRSSize(ccs)
	r := &SetupReport{
		Participants: participants,
		Constraints:  ccs.GetNbConstraints(),
		DomainSize:   uint64(domain),
	}

	// Universal part: does not depend on the circuit, only on its maximum size.
	start := time.Now()
	state := kzg.InitializeSetup(points)
	last := &state
	for i := range participants {
		// The first participant starts from the public initial state, the
		// others from the contribution of the one before.
		initial := kzg.InitializeSetup(points)
		next := &initial
		if i > 0 {
			next = new(kzg.MpcSetup)
			if err := clone(last, next); err != nil {
				return nil, nil, nil, err
			}
		}
		next.Contribute()
		received := new(kzg.MpcSetup)
		if err := clone(next, received); err != nil {
			return nil, nil, nil, err
		}
		if err := last.Verify(received); err != nil {
			return nil, nil, nil, fmt.Errorf("contribution %d: %w", i+1, err)
		}
		if err := save(fmt.Sprintf("universal_%d.bin", i+1), received); err != nil {
			return nil, nil, nil, err
		}
		last = received
	}
	r.Beacon = make([]byte, 32)
	if _, err := rand.Read(r.Beacon); err != nil {
		return nil, nil, nil, err
	}
	srs := last.Seal(r.Beacon)
	r.Universal = time.Since(start)

	// Part for this circuit: only public computations.
	start = time.Now()
	p, v, err := preprocess(m, ccs, srs, domain)
	if err != nil {
		return nil, nil, nil, err
	}
	r.Preprocessing = time.Since(start)
	return p, v, r, nil
}

// QuickSetup draws the secret of the universal part in one step with a single
// party. It is only for unit tests and for demonstrations.
func QuickSetup(m int) (*Prover, *Verifier, error) {
	ccs, err := Compile(m)
	if err != nil {
		return nil, nil, fmt.Errorf("compile: %w", err)
	}
	srs, domain, err := quickSRS(ccs)
	if err != nil {
		return nil, nil, err
	}
	return preprocess(m, ccs, srs, domain)
}

// QuickKeys does the same for any compiled circuit. The security tests need it
// for a circuit that is wrong on purpose.
func QuickKeys(ccs constraint.ConstraintSystem) (plonk.ProvingKey, plonk.VerifyingKey, error) {
	srs, domain, err := quickSRS(ccs)
	if err != nil {
		return nil, nil, err
	}
	return keys(ccs, srs, domain)
}

func quickSRS(ccs constraint.ConstraintSystem) (kzg.SRS, int, error) {
	points, domain := plonk.SRSSize(ccs)
	tau, err := rand.Int(rand.Reader, ccs.Field())
	if err != nil {
		return kzg.SRS{}, 0, err
	}
	srs, err := kzg.NewSRS(uint64(points), tau)
	if err != nil {
		return kzg.SRS{}, 0, fmt.Errorf("setup: %w", err)
	}
	return *srs, domain, nil
}

func preprocess(m int, ccs constraint.ConstraintSystem, srs kzg.SRS, domain int) (*Prover, *Verifier, error) {
	pk, vk, err := keys(ccs, srs, domain)
	if err != nil {
		return nil, nil, err
	}
	return &Prover{M: m, Constraints: ccs, Key: pk}, &Verifier{Key: vk}, nil
}

func keys(ccs constraint.ConstraintSystem, srs kzg.SRS, domain int) (plonk.ProvingKey, plonk.VerifyingKey, error) {
	// The prover needs the same points in a second form (Lagrange basis).
	points, err := kzg.ToLagrangeG1(slices.Clone(srs.Pk.G1[:domain]))
	if err != nil {
		return nil, nil, fmt.Errorf("lagrange form: %w", err)
	}
	lagrange := kzg.SRS{Pk: kzg.ProvingKey{G1: points}, Vk: srs.Vk}
	pk, vk, err := plonk.Setup(ccs, &srs, &lagrange)
	if err != nil {
		return nil, nil, fmt.Errorf("setup: %w", err)
	}
	return pk, vk, nil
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
