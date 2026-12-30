// Package demo runs one authentication in a single program and prints each
// step. The real simulation is in cmd/device and cmd/gateway.
package demo

import (
	"crypto/rand"
	"fmt"
	"log"

	"github.com/consensys/gnark/logger"

	ps "zkpauth/proofsystem"
	"zkpauth/systems"
)

// Run plays one session with the named proof system.
func Run(system string) {
	logger.Disable() // hide gnark's own messages

	fmt.Println("1) SETUP (once, before any session)")
	keys, err := systems.Setup(system, 1, 0, nil)
	check(err)
	prover, verifier := keys.Prover, keys.Verifier
	if keys.Columns > 0 {
		fmt.Printf("   no keys; table with %d rows and %d columns\n\n", keys.DomainSize, keys.Columns)
	} else {
		fmt.Printf("   constraints: %d\n\n", keys.Constraints)
	}

	fmt.Println("2) REGISTRATION (once per device)")
	k, err := prover.NewSecret() // stays on the device
	check(err)
	c, err := prover.Commit(k) // stored by the gateway
	check(err)
	fmt.Printf("   gateway stores c = %x...\n\n", c[:8])

	fmt.Println("3) CHALLENGE (gateway to device)")
	n := newNonce()
	fmt.Printf("   nonce n = %x...\n\n", n[:8])

	fmt.Println("4) PROVE (on the device)")
	answer, err := ps.Respond(prover, k, c, n)
	check(err)
	fmt.Printf("   answer t = %x...\n   proof size: %d bytes\n\n", answer.T[:8], len(answer.Proof))

	fmt.Println("5) VERIFY (on the gateway, without k)")
	statement := ps.Statement{C: c, N: n, T: answer.T}
	show("honest proof", ps.Check(verifier, statement, answer.Proof))

	fmt.Println("\n6) ATTACKS (all must be rejected)")
	wrong, err := prover.NewSecret()
	check(err)
	_, err = ps.Respond(prover, wrong, c, n)
	show("wrong secret", err)

	show("old proof, new nonce", ps.Check(verifier, ps.Statement{C: c, N: newNonce(), T: answer.T}, answer.Proof))

	damaged := append([]byte(nil), answer.Proof...)
	damaged[len(damaged)/2] ^= 1
	show("one changed bit", ps.Check(verifier, statement, damaged))
}

func newNonce() []byte {
	n := make([]byte, ps.NonceSize)
	_, err := rand.Read(n)
	check(err)
	return n
}

func show(name string, err error) {
	if err == nil {
		fmt.Printf("   %-22s ACCEPTED\n", name+":")
	} else {
		fmt.Printf("   %-22s REJECTED by the %s\n", name+":", ps.Component(err))
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
