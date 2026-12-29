package groth16

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

// Name identifies the proof system in files and records.
const Name = "groth16"

type parameters struct {
	System string `json:"system"`
	M      int    `json:"m"`
}

// Save writes the proving key for the device.
func (p *Prover) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(parameters{Name, p.M})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "parameters.json"), b, 0o644); err != nil {
		return err
	}
	return write(filepath.Join(dir, "proving.key"), p.Key.WriteRawTo)
}

// LoadProver reads the files written by Prover.Save and compiles the circuit.
// The points are not checked again, because the file is trusted.
func LoadProver(dir string) (*Prover, error) {
	b, err := os.ReadFile(filepath.Join(dir, "parameters.json"))
	if err != nil {
		return nil, err
	}
	var par parameters
	if err := json.Unmarshal(b, &par); err != nil {
		return nil, err
	}
	p := &Prover{M: par.M, Key: groth16.NewProvingKey(ecc.BLS12_381)}
	if p.Constraints, err = Compile(par.M); err != nil {
		return nil, err
	}
	return p, read(filepath.Join(dir, "proving.key"), p.Key.UnsafeReadFrom)
}

// Save writes the verifying key for the gateway.
func (v *Verifier) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return write(filepath.Join(dir, "verifying.key"), v.Key.WriteTo)
}

// LoadVerifier reads the file written by Verifier.Save.
func LoadVerifier(dir string) (*Verifier, error) {
	v := &Verifier{Key: groth16.NewVerifyingKey(ecc.BLS12_381)}
	return v, read(filepath.Join(dir, "verifying.key"), v.Key.ReadFrom)
}

func write(path string, f func(io.Writer) (int64, error)) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	w := bufio.NewWriter(file)
	if _, err := f(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return file.Close()
}

func read(path string, f func(io.Reader) (int64, error)) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = f(bufio.NewReader(file))
	return err
}
