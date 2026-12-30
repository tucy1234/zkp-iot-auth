// Package systems selects the proof system by its name. The programs use it, so
// that the same device, gateway and measurements work with every system.
package systems

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zkpauth/groth16"
	"zkpauth/plonk"
	ps "zkpauth/proofsystem"
	"zkpauth/stark"
)

// Default is used when no system is named.
const Default = groth16.Name

// Names lists all systems.
var Names = []string{groth16.Name, plonk.Name, stark.Name}

// Usage is the help text of the -system flag.
var Usage = "proof system: " + strings.Join(Names, " or ")

// Prover is the common interface plus what setup and measurements need.
type Prover interface {
	ps.Prover
	Solve(witness any) error
	Save(dir string) error
}

// Verifier is the common interface plus saving the key.
type Verifier interface {
	ps.Verifier
	Save(dir string) error
}

// Phase is one part of the setup.
type Phase struct {
	Name string
	Time time.Duration
}

// Keys is the result of a setup.
type Keys struct {
	System       string
	Prover       Prover
	Verifier     Verifier
	Constraints  int // for the STARK: equations for each row of its table
	Columns      int // only for the STARK: columns of its table
	DomainSize   uint64
	ProvingKey   io.WriterTo // nil for the STARK, which has no keys
	VerifyingKey io.WriterTo // nil for the STARK
	Phases       []Phase     // empty after a quick setup and for the STARK
	Report       any         // empty after a quick setup
}

// Setup runs the ceremony. With 0 participants it uses the one-step setup. The
// STARK has no ceremony, because its parameters contain no secret.
func Setup(system string, m, participants int, save func(name string, data io.WriterTo) error) (*Keys, error) {
	k := &Keys{System: system}
	switch system {
	case groth16.Name:
		var p *groth16.Prover
		var v *groth16.Verifier
		var err error
		if participants == 0 {
			p, v, err = groth16.QuickSetup(m)
		} else {
			var r *groth16.SetupReport
			p, v, r, err = groth16.Setup(m, participants, save)
			if err == nil {
				k.Report = r
				k.Phases = []Phase{{"phase 1 (general)", r.Phase1}, {"phase 2 (this circuit)", r.Phase2}}
			}
		}
		if err != nil {
			return nil, err
		}
		k.Prover, k.Verifier, k.ProvingKey, k.VerifyingKey = p, v, p.Key, v.Key
		k.Constraints = p.Constraints.GetNbConstraints()
		k.DomainSize = powerOfTwo(k.Constraints)
	case plonk.Name:
		var p *plonk.Prover
		var v *plonk.Verifier
		var err error
		if participants == 0 {
			p, v, err = plonk.QuickSetup(m)
		} else {
			var r *plonk.SetupReport
			p, v, r, err = plonk.Setup(m, participants, save)
			if err == nil {
				k.Report = r
				k.Phases = []Phase{{"universal ceremony", r.Universal}, {"keys for this circuit", r.Preprocessing}}
			}
		}
		if err != nil {
			return nil, err
		}
		k.Prover, k.Verifier, k.ProvingKey, k.VerifyingKey = p, v, p.Key, v.Key
		k.Constraints = p.Constraints.GetNbConstraints()
		// PLONK also needs one row for each public value.
		k.DomainSize = powerOfTwo(k.Constraints + p.Constraints.GetNbPublicVariables())
	case stark.Name:
		p, v, err := stark.New(m)
		if err != nil {
			return nil, err
		}
		rows, columns, constraints, err := stark.Size(m)
		if err != nil {
			return nil, err
		}
		k.Prover, k.Verifier = p, v
		k.Constraints, k.Columns, k.DomainSize = constraints, columns, uint64(rows)
		k.Report = map[string]int{"Rows": rows, "Columns": columns, "Constraints": constraints}
	default:
		return nil, unknown(system)
	}
	return k, nil
}

// Save writes the proving key for the device and the verifying key for the
// gateway. Both folders also record the name of the system.
func (k *Keys) Save(device, gateway string) error {
	if err := os.MkdirAll(gateway, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(map[string]string{"system": k.System})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(gateway, parameters), b, 0o644); err != nil {
		return err
	}
	// After that, because the STARK adds m to this file.
	if err := k.Verifier.Save(gateway); err != nil {
		return err
	}
	return k.Prover.Save(device)
}

// LoadProver reads the files of the device.
func LoadProver(system, dir string) (Prover, error) {
	if err := expect(system, dir); err != nil {
		return nil, err
	}
	switch system {
	case plonk.Name:
		return plonk.LoadProver(dir)
	case stark.Name:
		return stark.LoadProver(dir)
	}
	return groth16.LoadProver(dir)
}

// LoadVerifier reads the files of the gateway.
func LoadVerifier(system, dir string) (Verifier, error) {
	if err := expect(system, dir); err != nil {
		return nil, err
	}
	switch system {
	case plonk.Name:
		return plonk.LoadVerifier(dir)
	case stark.Name:
		return stark.LoadVerifier(dir)
	}
	return groth16.LoadVerifier(dir)
}

// Folder is the default place of the keys. PLONK and the STARK have
// their own folders, so that all systems can be used without deleting anything.
func Folder(system, name string) string {
	if system == Default {
		return filepath.Join("data", name)
	}
	return filepath.Join("data", system, name)
}

// Check returns an error for an unknown name.
func Check(system string) error {
	for _, n := range Names {
		if system == n {
			return nil
		}
	}
	return unknown(system)
}

const parameters = "parameters.json"

// expect stops with a clear message if the keys belong to another system.
func expect(system, dir string) error {
	if err := Check(system); err != nil {
		return err
	}
	found := struct{ System string }{groth16.Name} // older gateway folders have no such file
	b, err := os.ReadFile(filepath.Join(dir, parameters))
	if err == nil {
		err = json.Unmarshal(b, &found)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if found.System != system {
		return fmt.Errorf("the keys in %s are for %s, not for %s; use -system %s or run setup again",
			dir, found.System, system, found.System)
	}
	return nil
}

func unknown(system string) error {
	return fmt.Errorf("unknown proof system %q, use %s", system, strings.Join(Names, " or "))
}

func powerOfTwo(n int) uint64 {
	p := uint64(1)
	for p < uint64(n) {
		p *= 2
	}
	return p
}
