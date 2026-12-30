package systems

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark/logger"

	ps "zkpauth/proofsystem"
	"zkpauth/stark"
)

// All systems must work through the same calls, and keys of one system must
// not be loaded as keys of the other.
func TestSaveAndLoad(t *testing.T) {
	logger.Disable()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range Names {
		if name == stark.Name && !stark.Available {
			continue
		}
		dir := t.TempDir()
		device, gateway := filepath.Join(dir, "device"), filepath.Join(dir, "gateway")
		k, err := Setup(name, 1, 0, nil)
		check(err)
		check(k.Save(device, gateway))
		p, err := LoadProver(name, device)
		check(err)
		v, err := LoadVerifier(name, gateway)
		check(err)

		secret, err := p.NewSecret()
		check(err)
		c, err := p.Commit(secret)
		check(err)
		n := make([]byte, ps.NonceSize)
		a, err := ps.Respond(p, secret, c, n)
		check(err)
		check(ps.Check(v, ps.Statement{C: c, N: n, T: a.T}, a.Proof))

		other := Names[(i+1)%len(Names)]
		if _, err := LoadProver(other, device); err == nil || !strings.Contains(err.Error(), "-system "+name) {
			t.Fatalf("the %s keys were loaded as %s: %v", name, other, err)
		}
		if _, err := LoadVerifier(other, gateway); err == nil || !strings.Contains(err.Error(), "-system "+name) {
			t.Fatalf("the %s key was loaded as %s: %v", name, other, err)
		}
	}
	if _, err := Setup("other", 1, 0, nil); err == nil {
		t.Fatal("an unknown system was accepted")
	}
}
