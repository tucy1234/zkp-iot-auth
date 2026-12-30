package stark

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Name identifies the proof system in files and records.
const Name = "stark"

const file = "parameters.json"

type parameters struct {
	System string `json:"system"`
	M      int    `json:"m"`
}

// Save writes the settings for the device. There is no key.
func (p *Prover) Save(dir string) error { return save(dir, p.M) }

// Save writes the settings for the gateway. There is no key.
func (v *Verifier) Save(dir string) error { return save(dir, v.M) }

func save(dir string, m int) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(parameters{Name, m})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, file), b, 0o644)
}

// LoadProver reads the file written by Prover.Save.
func LoadProver(dir string) (*Prover, error) {
	p, _, err := load(dir)
	return p, err
}

// LoadVerifier reads the file written by Verifier.Save.
func LoadVerifier(dir string) (*Verifier, error) {
	_, v, err := load(dir)
	return v, err
}

func load(dir string) (*Prover, *Verifier, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, nil, err
	}
	var par parameters
	if err := json.Unmarshal(b, &par); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	return New(par.M)
}
