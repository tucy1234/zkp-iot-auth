// Command sectest runs the security tests T1 to T7 and writes one record per
// trial. A passed test does not prove security; a failed one shows an error.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"time"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/logger"

	"zkpauth/plonk"
	ps "zkpauth/proofsystem"
	"zkpauth/session"
	"zkpauth/stark"
	"zkpauth/systems"
)

// record is one line of the result file.
type record struct {
	System    string `json:"system"`
	Test      string `json:"test"`
	Variant   string `json:"variant"`
	Trial     int    `json:"trial"`
	Seed      uint64 `json:"seed"`
	Expected  string `json:"expected"`
	Decision  string `json:"decision"`
	Component string `json:"component"`
	Clean     bool   `json:"clean"` // false if the program crashed
	Pass      bool   `json:"pass"`
}

const (
	accept = "accept"
	reject = "reject"
)

// lifetime of a nonce in the tests. It is long, because one honest answer waits
// until all attacks are finished.
const lifetime = 24 * time.Hour

// bench holds everything the tests share.
type bench struct {
	*target
	seed    uint64
	rng     *mrand.Rand
	out     *json.Encoder
	summary []*row
}

type row struct {
	test, variant, expected string
	allowed                 []string
	trials, passed          int
	components              map[string]int
}

// run repeats one variant. allowed lists the components that may decide.
func (b *bench) run(test, variant, expected string, allowed []string, trials int, f func() error) {
	r := &row{test: test, variant: variant, expected: expected, allowed: allowed, components: map[string]int{}}
	b.summary = append(b.summary, r)
	for i := range trials {
		rec := record{System: b.system, Test: test, Variant: variant, Trial: i, Seed: b.seed, Expected: expected}
		err, clean := protect(f)
		var broken *brokenTest
		if errors.As(err, &broken) {
			log.Fatalf("%s %s: the test itself failed: %v", test, variant, broken.err)
		}
		rec.Clean, rec.Decision, rec.Component = clean, accept, session.Component(err)
		if err != nil {
			rec.Decision = reject
		}
		if !clean {
			rec.Component = "crash"
		}
		rec.Pass = clean && rec.Decision == expected && (expected == accept || contains(allowed, rec.Component))
		r.trials++
		r.components[rec.Component]++
		if rec.Pass {
			r.passed++
		}
		check(b.out.Encode(rec))
	}
}

// protect turns a crash into a record instead of stopping the tests.
func protect(f func() error) (err error, clean bool) {
	defer func() {
		if p := recover(); p != nil {
			if broken, ok := p.(*brokenTest); ok {
				err, clean = broken, true
				return
			}
			err, clean = fmt.Errorf("panic: %v", p), false
		}
	}()
	return f(), true
}

// brokenTest marks an error in the test preparation, not a rejection.
type brokenTest struct{ err error }

func (b *brokenTest) Error() string { return b.err.Error() }

func must[T any](v T, err error) T {
	if err != nil {
		panic(&brokenTest{err})
	}
	return v
}

func main() {
	log.SetFlags(0)
	logger.Disable()
	system := flag.String("system", systems.Default, systems.Usage)
	trials := flag.Int("trials", 1000, "trials for the tests with random changes")
	seed := flag.Uint64("seed", 1, "seed for the random changes")
	out := flag.String("out", "results/security", "folder for the records")
	library := flag.Bool("library-parser", false, "only show what gnark's own parser does with a false length field (it may crash)")
	flag.Parse()
	check(systems.Check(*system))
	var t *target
	switch *system {
	case plonk.Name:
		t = plonkTarget()
	case stark.Name:
		t = starkTarget()
	default:
		t = groth16Target()
	}
	if *library {
		libraryParser(t)
		return
	}

	check(os.MkdirAll(*out, 0o755))
	f, err := os.Create(filepath.Join(*out, *system+".jsonl"))
	check(err)
	defer f.Close()

	b := &bench{target: t, seed: *seed, rng: mrand.New(mrand.NewPCG(*seed, 0)), out: json.NewEncoder(f)}
	b.all(*trials)

	failed := false
	fmt.Printf("%-4s %-48s %-8s %-11s %s\n", "test", "variant", "expected", "passed", "decided by")
	for _, r := range b.summary {
		fmt.Printf("%-4s %-48s %-8s %4d/%-6d %v\n", r.test, r.variant, r.expected, r.passed, r.trials, r.components)
		failed = failed || r.passed != r.trials
	}
	if failed {
		log.Fatal("some results differ from the expected behavior")
	}
}

// libraryParser gives a proof with a false length field to gnark directly,
// without the length check of this project. The field claims 2^32-1 extra
// points, and the library reserves memory for them before it reads any.
func libraryParser(t *target) {
	b := &bench{target: t}
	_, _, r := b.fresh()
	for i, offset := range t.lengths {
		bad := patch(r.Proof, offset, []byte{255, 255, 255, 255})
		fmt.Printf("length field %d\n", i+1)
		fmt.Println("  this project:", ps.Component(ps.Check(t.verifier, ps.Statement{T: r.T}, bad)), "rejects it")
		fmt.Println("  gnark alone:", t.library(bad))
	}
}

func (b *bench) device(g *session.Gateway, id string) *session.Device {
	d := must(session.NewDevice(id, b.prover))
	if err := g.Register(id, d.C); err != nil {
		panic(&brokenTest{err})
	}
	return d
}

// fresh returns a gateway, a device, and an honest answer that was not sent yet.
func (b *bench) fresh() (*session.Gateway, *session.Device, session.Response) {
	g := session.NewGateway(b.verifier, lifetime)
	d := b.device(g, "a")
	return g, d, must(d.Answer(must(g.NewChallenge("a"))))
}

func (b *bench) all(n int) {
	few := max(1, n/10) // for tests without random changes
	verifier, parser := []string{"verifier"}, []string{"parser"}
	sess := []string{"session check"}

	// One honest session that the proof tests reuse. It is never consumed,
	// because all changed answers must be rejected.
	g, d, good := b.fresh()
	proof := must(b.verifier.Parse(good.T, good.Proof))
	send := func(t, proof []byte) error {
		r := good
		r.T, r.Proof = t, proof
		return g.Handle(r)
	}

	// T1: valid proof
	b.run("T1", "honest device", accept, nil, few, func() error {
		g, _, r := b.fresh()
		return g.Handle(r)
	})

	// T2: wrong witness
	b.run("T2", "a: wrong secret, normal prover", reject, []string{"prover"}, few, func() error {
		_, w := must2(b.prover.Witness(must(b.prover.NewSecret()), d.C, newNonce()))
		_, err := b.prover.Prove(w)
		return err
	})
	b.run("T2", "b: wrong secret, prover without check", reject, verifier, few, func() error {
		ch := must(g.NewChallenge("a"))
		t, forged := b.forge(must(b.prover.NewSecret()), d.C, ch.Nonce)
		return g.Handle(session.Response{ID: "a", Session: ch.Session, T: t, Proof: forged})
	})

	// T3: modified proof
	for i, name := range b.parts {
		b.run("T3", "a: "+name+" replaced", reject, verifier, few, func() error {
			return send(good.T, b.replace(proof, i))
		})
	}
	b.run("T3", "b: one random bit changed", reject, []string{"parser", "verifier"}, n, func() error {
		bad := bytes.Clone(good.Proof)
		bad[b.rng.IntN(len(bad))] ^= 1 << b.rng.IntN(8)
		return send(good.T, bad)
	})
	statement := func(r session.Response, d *session.Device, ch session.Challenge) ps.Statement {
		return ps.Statement{C: d.C, N: ch.Nonce, T: r.T}
	}
	if b.rerandomize != nil {
		b.run("T3", "c: re-randomized proof (not a forgery)", accept, nil, few, func() error {
			g := session.NewGateway(b.verifier, lifetime)
			d := b.device(g, "a")
			r := must(d.Answer(must(g.NewChallenge("a"))))
			other := b.rerandomize(must(b.verifier.Parse(r.T, r.Proof)))
			if bytes.Equal(other, r.Proof) {
				panic(&brokenTest{errors.New("the proof did not change")})
			}
			r.Proof = other
			return g.Handle(r)
		})
	}

	// T4: modified public input
	b.run("T4", "a: t changed in the answer", reject, verifier, few, func() error {
		return send(b.value(), good.Proof)
	})
	ch := must(g.NewChallenge("a"))
	r := must(d.Answer(ch))
	st := statement(r, d, ch)
	check(ps.Check(b.verifier, st, r.Proof)) // the unchanged statement is valid
	b.run("T4", "b: c changed at the verifier", reject, verifier, few, func() error {
		return ps.Check(b.verifier, ps.Statement{C: b.value(), N: st.N, T: st.T}, r.Proof)
	})
	b.run("T4", "b: n changed at the verifier", reject, verifier, few, func() error {
		return ps.Check(b.verifier, ps.Statement{C: st.C, N: newNonce(), T: st.T}, r.Proof)
	})
	b.run("T4", "b: t changed at the verifier", reject, verifier, few, func() error {
		return ps.Check(b.verifier, ps.Statement{C: st.C, N: st.N, T: b.value()}, r.Proof)
	})
	// The nonce is missing in the equations here. Groth16 then accepts the proof
	// for every nonce. PLONK and the STARK do not, because their challenges
	// always depend on all public values.
	expected, by := reject, verifier
	if b.weakAccept {
		expected, by = accept, nil
	}
	b.run("T4", "control: unused nonce, other n (weak circuit)", expected, by, 1, func() error {
		same, other, err := b.weak()
		if err != nil || same != nil {
			panic(&brokenTest{errors.Join(err, same, errors.New("weak circuit"))})
		}
		if other != nil {
			return fmt.Errorf("%w: %v", ps.ErrVerify, other)
		}
		return nil
	})

	// T5: replay
	b.run("T5", "a: again in the same session", reject, sess, few, func() error {
		g, _, r := b.fresh()
		first(g.Handle(r))
		return g.Handle(r)
	})
	b.run("T5", "a-control: same, without session check", accept, nil, few, func() error {
		first(ps.Check(b.verifier, st, r.Proof))
		return ps.Check(b.verifier, st, r.Proof)
	})
	b.run("T5", "b: old answer in a new session", reject, verifier, few, func() error {
		g, _, r := b.fresh()
		first(g.Handle(r))
		r.Session = must(g.NewChallenge("a")).Session
		return g.Handle(r)
	})
	// Accept here means: exactly one of the copies was accepted.
	b.run("T5", "c: 8 copies at once, exactly one accepted", accept, nil, few, func() error {
		g, _, r := b.fresh()
		var wg sync.WaitGroup
		results := make([]error, 8)
		for i := range results {
			wg.Go(func() { results[i] = g.Handle(r) })
		}
		wg.Wait()
		accepted := 0
		for _, err := range results {
			if err == nil {
				accepted++
			} else if !errors.Is(err, session.ErrSession) {
				return err
			}
		}
		if accepted != 1 {
			return fmt.Errorf("%d copies accepted", accepted)
		}
		return nil
	})

	// T6: nonce manipulation
	b.run("T6", "a: nonce replaced on the way to the device", reject, verifier, few, func() error {
		ch := must(g.NewChallenge("a"))
		ch.Nonce = newNonce()
		return g.Handle(must(d.Answer(ch)))
	})
	b.run("T6", "b: expired nonce", reject, sess, few, func() error {
		g, _, r := b.fresh()
		g.Now = func() time.Time { return time.Now().Add(2 * lifetime) }
		return g.Handle(r)
	})
	other := b.device(g, "b")
	b.run("T6", "c: nonce of another device, own id", reject, sess, few, func() error {
		return g.Handle(must(other.Answer(must(g.NewChallenge("a")))))
	})
	b.run("T6", "c: nonce of another device, false id", reject, verifier, few, func() error {
		r := must(other.Answer(must(g.NewChallenge("a"))))
		r.ID = "a"
		return g.Handle(r)
	})

	// T7: malformed proof
	b.run("T7", "empty", reject, parser, 1, func() error { return send(good.T, nil) })
	b.run("T7", "truncated", reject, parser, n, func() error {
		return send(good.T, good.Proof[:b.rng.IntN(len(good.Proof))])
	})
	b.run("T7", "oversized", reject, parser, n, func() error {
		return send(good.T, append(bytes.Clone(good.Proof), b.bytes(1+b.rng.IntN(4096))...))
	})
	b.run("T7", "random bytes", reject, parser, n, func() error {
		return send(good.T, b.bytes(len(good.Proof)))
	})
	for i, offset := range b.lengths {
		name := "false length field"
		if i > 0 {
			name = "false second length field"
		}
		b.run("T7", name, reject, parser, 1, func() error {
			return send(good.T, patch(good.Proof, offset, []byte{255, 255, 255, 255}))
		})
	}
	b.run("T7", "t not reduced (t + field size)", reject, parser, 1, func() error {
		return send(b.notReduced(good.T), good.Proof)
	})
	if b.secondLength != nil {
		b.run("T7", "length field with a longer encoding", reject, parser, 1, func() error {
			return send(good.T, b.secondLength(good.Proof))
		})
	}
	if len(b.points) > 0 {
		b.run("T7", "coordinate not reduced", reject, parser, 1, func() error {
			x := fp.Modulus().FillBytes(make([]byte, 48)) // stands for 0
			x[0] |= 0x80
			return send(good.T, patch(good.Proof, 0, x))
		})
	}
	for _, c := range b.numbers {
		b.run("T7", c.name+" not reduced", reject, parser, 1, func() error {
			x := b.notReduced(good.Proof[c.offset : c.offset+c.size])
			return send(good.T, patch(good.Proof, c.offset, x))
		})
	}
	for _, c := range b.points {
		b.run("T7", c.name+" not on the curve", reject, parser, few, func() error {
			return send(good.T, patch(good.Proof, c.offset, b.point(c.size, false)))
		})
		b.run("T7", c.name+" on the curve, wrong subgroup", reject, parser, few, func() error {
			return send(good.T, patch(good.Proof, c.offset, b.point(c.size, true)))
		})
	}

	// After all attacks, the untouched answer must still be accepted once.
	b.run("T1", "honest answer after all attacks", accept, nil, 1, func() error { return g.Handle(good) })
}

// point returns a compressed point with a random x: either one that is on the
// curve but outside the correct subgroup, or one that is not on the curve.
func (b *bench) point(size int, onCurve bool) []byte {
	for {
		x := b.bytes(size)
		for i := 0; i < size; i += 48 {
			x[i] &= 0x0f // keeps the coordinate below the field size
		}
		x[0] |= 0x80
		d := curve.NewDecoder(bytes.NewReader(x), curve.NoSubgroupChecks())
		var err error
		var inSubgroup bool
		if size == 48 {
			var p curve.G1Affine
			err = d.Decode(&p)
			inSubgroup = p.IsInSubGroup()
		} else {
			var p curve.G2Affine
			err = d.Decode(&p)
			inSubgroup = p.IsInSubGroup()
		}
		if onCurve && err == nil && !inSubgroup || !onCurve && err != nil {
			return x
		}
	}
}

// plusFieldSize returns a second encoding of the same field element. It always
// fits, because two times the field size is smaller than 2^256.
func plusFieldSize(b []byte) []byte {
	x := new(big.Int).SetBytes(b)
	return x.Add(x, fr.Modulus()).FillBytes(make([]byte, fr.Bytes))
}

func (b *bench) bytes(n int) []byte {
	x := make([]byte, n)
	for i := range x {
		x[i] = byte(b.rng.Uint32())
	}
	return x
}

func patch(b []byte, offset int, with []byte) []byte {
	c := bytes.Clone(b)
	copy(c[offset:], with)
	return c
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(&brokenTest{err})
	}
	return a, b
}

// first stops the test if an honest answer was not accepted.
func first(err error) {
	if err != nil {
		panic(&brokenTest{err})
	}
}

func element(b []byte) (x fr.Element) { x.SetBytes(b); return x }

func random() []byte {
	var x fr.Element
	must(x.SetRandom())
	b := x.Bytes()
	return b[:]
}

func newNonce() []byte {
	n := make([]byte, ps.NonceSize)
	must(rand.Read(n))
	return n
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
