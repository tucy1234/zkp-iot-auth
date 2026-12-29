// Command bench measures the costs of the proof system and writes raw records.
//
// Every repetition uses a new secret and a new nonce. In each round, all values
// of m are measured once in random order. Peak memory is measured in separate
// processes, one per operation.
package main

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/consensys/gnark/logger"

	"zkpauth/groth16"
	ps "zkpauth/proofsystem"
)

// target is one combination of proof system and m.
type target struct {
	m        int
	dir      string
	prover   *groth16.Prover
	verifier *groth16.Verifier
}

func main() {
	log.SetFlags(log.Ltime)
	logger.Disable()
	list := flag.String("m", "1,4,16,64,256,1024", "values of m")
	reps := flag.Int("reps", 100, "measured repetitions")
	warmup := flag.Int("warmup", 10, "repetitions before the measurement, not recorded as results")
	threads := flag.Int("threads", 1, "number of threads")
	seed := flag.Uint64("seed", 1, "seed for the order")
	profile := flag.String("profile", "unrestricted", "name of the device profile, only for the records")
	participants := flag.Int("participants", 1, "participants per ceremony phase; 0 skips the ceremony (trial runs only)")
	memReps := flag.Int("memreps", 5, "separate processes per memory measurement")
	out := flag.String("out", "results/bench", "folder for the records")
	child := flag.String("child", "", "internal: run one operation for the memory measurement")
	dir := flag.String("dir", "", "internal: key folder for -child")
	flag.Parse()
	runtime.GOMAXPROCS(*threads)

	if *child != "" {
		runChild(*child, *dir)
		return
	}
	check(os.MkdirAll(*out, 0o755))
	var ms []int
	for _, s := range strings.Split(*list, ",") {
		m, err := strconv.Atoi(strings.TrimSpace(s))
		check(err)
		ms = append(ms, m)
	}
	writeEnvironment(*out, *threads, *reps, *warmup, *participants, *profile, *seed)

	// One-time costs. The ceremony is slow, so it may use all cores. Everything
	// after it uses only the chosen number of threads.
	cores := runtime.NumCPU()
	runtime.GOMAXPROCS(cores)
	setup := newTable(*out, "setup.csv", "system", "m", "setup_threads", "setup", "participants", "constraints",
		"domain_size", "phase1_ms", "phase2_ms", "proving_key_bytes", "verifying_key_bytes")
	var targets []*target
	for _, m := range ms {
		t := &target{m: m, dir: filepath.Join(*out, "keys", fmt.Sprintf("groth16_m%d", m))}
		var err error
		kind, phase1, phase2 := "ceremony", "", ""
		if *participants > 0 {
			var r *groth16.SetupReport
			t.prover, t.verifier, r, err = groth16.Setup(m, *participants, nil)
			check(err)
			phase1, phase2 = ms3(r.Phase1), ms3(r.Phase2)
		} else {
			kind = "quick"
			t.prover, t.verifier, err = groth16.QuickSetup(m)
			check(err)
		}
		check(t.prover.Save(t.dir))
		check(t.verifier.Save(t.dir))
		pk, vk := size(t.prover.Key), size(t.verifier.Key)
		n := t.prover.Constraints.GetNbConstraints()
		setup.row(groth16.Name, m, cores, kind, *participants, n, nextPowerOfTwo(n), phase1, phase2, pk, vk)
		log.Printf("m=%d: keys ready, %d constraints", m, n)
		targets = append(targets, t)
	}
	setup.close()
	runtime.GOMAXPROCS(*threads)

	// Costs per session.
	runs := newTable(*out, "runs.csv", "system", "m", "threads", "profile", "round", "warmup", "witness_ms", "solve_ms",
		"prove_ms", "serialize_ms", "parse_ms", "verify_ms", "prove_cpu_ms", "verify_cpu_ms",
		"proof_bytes", "traffic_bytes", "error")
	rng := mrand.New(mrand.NewPCG(*seed, 0))
	for round := range *warmup + *reps {
		rng.Shuffle(len(targets), func(i, j int) { targets[i], targets[j] = targets[j], targets[i] })
		for _, t := range targets {
			r := measure(t)
			runs.row(groth16.Name, t.m, *threads, *profile, round, round < *warmup, r.witness, r.solve, r.prove, r.serialize,
				r.parse, r.verify, r.proveCPU, r.verifyCPU, r.proofBytes, r.traffic, r.err)
		}
		if (round+1)%10 == 0 {
			log.Printf("round %d of %d", round+1, *warmup+*reps)
		}
	}
	runs.close()

	// Peak memory.
	memory := newTable(*out, "memory.csv", "system", "m", "threads", "profile", "operation", "run", "peak_kb", "error")
	self, err := os.Executable()
	check(err)
	for range *memReps {
		for _, t := range targets {
			for _, op := range []string{"load-prover", "prove", "load-verifier", "verify"} {
				cmd := exec.Command(self, "-child", op, "-dir", t.dir, "-threads", strconv.Itoa(*threads))
				cmd.Stderr = os.Stderr
				b, err := cmd.Output()
				peak, failure := strings.TrimSpace(string(b)), ""
				if err != nil { // for example, killed because the memory limit was reached
					peak, failure = "", err.Error()
				}
				memory.row(groth16.Name, t.m, *threads, *profile, op, memory.rows, peak, failure)
			}
		}
	}
	memory.close()
	log.Printf("records written to %s", *out)
}

type result struct {
	witness, solve, prove, serialize, parse, verify string
	proveCPU, verifyCPU                             string
	proofBytes, traffic                             int
	err                                             string
}

// measure runs one complete session. An error is recorded, not hidden.
func measure(t *target) (r result) {
	fail := func(err error) result { r.err = err.Error(); return r }
	k, err := t.prover.NewSecret()
	if err != nil {
		return fail(err)
	}
	c, err := t.prover.Commit(k)
	if err != nil {
		return fail(err)
	}
	n := make([]byte, ps.NonceSize)
	if _, err := rand.Read(n); err != nil {
		return fail(err)
	}

	var s ps.Statement
	var w, proof, parsed any
	var b []byte
	if r.witness, _, err = timed(func() (err error) { s, w, err = t.prover.Witness(k, c, n); return }); err != nil {
		return fail(err)
	}
	// Prove repeats this step internally. It is measured to show its share.
	if r.solve, _, err = timed(func() error { return t.prover.Solve(w) }); err != nil {
		return fail(err)
	}
	if r.prove, r.proveCPU, err = timed(func() (err error) { proof, err = t.prover.Prove(w); return }); err != nil {
		return fail(err)
	}
	if r.serialize, _, err = timed(func() (err error) { b, err = t.prover.Serialize(proof); return }); err != nil {
		return fail(err)
	}
	if r.parse, _, err = timed(func() (err error) { parsed, err = t.verifier.Parse(s.T, b); return }); err != nil {
		return fail(err)
	}
	if r.verify, r.verifyCPU, err = timed(func() error { return t.verifier.Verify(s, parsed) }); err != nil {
		return fail(err)
	}
	r.proofBytes = len(b)
	r.traffic = len(n) + len(s.T) + len(b) // nonce, t and proof, without ids and JSON
	return r
}

// timed returns wall time and CPU time in milliseconds.
func timed(f func() error) (wall, cpu string, err error) {
	runtime.GC() // garbage of earlier steps should not disturb this one
	c0 := cpuTime()
	start := time.Now()
	err = f()
	d := time.Since(start)
	c1 := cpuTime()
	return ms3(d), ms3(c1 - c0), err
}

// runChild performs one operation, so that the peak memory of the process
// belongs to this operation. The load variants show the share of the keys.
func runChild(op, dir string) {
	switch op {
	case "load-prover", "prove":
		p, err := groth16.LoadProver(dir)
		check(err)
		k, err := p.NewSecret()
		check(err)
		c, err := p.Commit(k)
		check(err)
		n := make([]byte, ps.NonceSize)
		if op == "prove" {
			a, err := ps.Respond(p, k, c, n)
			check(err)
			b, err := json.Marshal(struct {
				S ps.Statement
				P []byte
			}{ps.Statement{C: c, N: n, T: a.T}, a.Proof})
			check(err)
			check(os.WriteFile(filepath.Join(dir, "example.json"), b, 0o644))
		}
	case "load-verifier", "verify":
		v, err := groth16.LoadVerifier(dir)
		check(err)
		if op == "verify" {
			b, err := os.ReadFile(filepath.Join(dir, "example.json"))
			check(err)
			var e struct {
				S ps.Statement
				P []byte
			}
			check(json.Unmarshal(b, &e))
			check(ps.Check(v, e.S, e.P))
		}
	default:
		check(errors.New("unknown operation " + op))
	}
	fmt.Println(peakMemory())
}

func writeEnvironment(out string, threads, reps, warmup, participants int, profile string, seed uint64) {
	versions := map[string]string{}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if strings.Contains(d.Path, "consensys") {
				versions[d.Path] = d.Version
			}
		}
	}
	b, err := json.MarshalIndent(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339), "os": runtime.GOOS, "arch": runtime.GOARCH,
		"cpu": cpuModel(), "logical_cpus": runtime.NumCPU(), "go": runtime.Version(), "libraries": versions,
		"curve": "BLS12-381", "hash": "Poseidon2, width 2, 8 full and 56 partial rounds",
		"threads": threads, "profile": profile, "repetitions": reps, "warmup": warmup,
		"participants": participants, "seed": seed,
	}, "", "  ")
	check(err)
	check(os.WriteFile(filepath.Join(out, "environment.json"), b, 0o644))
}

func cpuModel() string {
	b, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(b), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(name) == "model name" {
			return strings.TrimSpace(value)
		}
	}
	return "unknown, please add by hand"
}

func size(k io.WriterTo) int64 {
	n, err := k.WriteTo(io.Discard)
	check(err)
	return n
}

func nextPowerOfTwo(n int) int {
	p := 1
	for p < n {
		p *= 2
	}
	return p
}

func ms3(d time.Duration) string {
	return strconv.FormatFloat(float64(d.Nanoseconds())/1e6, 'f', 4, 64)
}

// table is a CSV file.
type table struct {
	f    *os.File
	w    *csv.Writer
	rows int
}

func newTable(dir, name string, header ...string) *table {
	f, err := os.Create(filepath.Join(dir, name))
	check(err)
	t := &table{f: f, w: csv.NewWriter(f)}
	check(t.w.Write(header))
	return t
}

func (t *table) row(values ...any) {
	s := make([]string, len(values))
	for i, v := range values {
		s[i] = fmt.Sprint(v)
	}
	check(t.w.Write(s))
	t.w.Flush() // keep finished rows even if a later step fails
	check(t.w.Error())
	t.rows++
}

func (t *table) close() { check(t.f.Close()) }

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
