// Command bench measures the costs of the proof systems and writes raw records.
//
// Every repetition uses a new secret and a new nonce. In each round, all systems
// and values of m are measured once in random order. Peak memory is measured in separate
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

	ps "zkpauth/proofsystem"
	"zkpauth/stark"
	"zkpauth/systems"
)

// rustCPU is the processor for which the STARK library was compiled. The
// Dockerfile sets it, so that the records show it.
var rustCPU = "unknown"

// target is one combination of proof system and m.
type target struct {
	system   string
	m        int
	dir      string
	prover   systems.Prover
	verifier systems.Verifier
}

func main() {
	log.SetFlags(log.Ltime)
	logger.Disable()
	systemList := flag.String("system", systems.Default, systems.Usage+", or several with commas")
	list := flag.String("m", "1,4,16,64,256,1024", "values of m")
	reps := flag.Int("reps", 100, "measured repetitions")
	warmup := flag.Int("warmup", 10, "repetitions before the measurement, not recorded as results")
	threads := flag.Int("threads", 1, "number of threads")
	seed := flag.Uint64("seed", 1, "seed for the order")
	profile := flag.String("profile", "unrestricted", "name of the device profile, only for the records")
	participants := flag.Int("participants", 1, "ceremony participants; 0 skips the ceremony (trial runs only)")
	memReps := flag.Int("memreps", 5, "separate processes per memory measurement")
	out := flag.String("out", "", "folder for the records (default results/bench for groth16, otherwise for example results/bench-plonk)")
	keys := flag.String("keys", "", "folder with the keys of an earlier run (its keys folder); skips the setup, like a device that gets its keys in advance")
	child := flag.String("child", "", "internal: run one operation for the memory measurement")
	dir := flag.String("dir", "", "internal: key folder for -child")
	flag.Parse()
	runtime.GOMAXPROCS(*threads)
	if *threads > 1 && strings.Contains(*systemList, stark.Name) {
		log.Fatal("the STARK always uses one thread, so -threads must be 1 for a fair comparison")
	}

	if *child != "" {
		runChild(*child, *systemList, *dir)
		return
	}
	var names []string
	for _, s := range strings.Split(*systemList, ",") {
		names = append(names, strings.TrimSpace(s))
		check(systems.Check(names[len(names)-1]))
	}
	if *out == "" {
		*out = filepath.Join("results", "bench")
		if len(names) > 1 || names[0] != systems.Default {
			*out += "-" + strings.Join(names, "-")
		}
	}
	check(os.MkdirAll(*out, 0o755))
	var ms []int
	for _, s := range strings.Split(*list, ",") {
		m, err := strconv.Atoi(strings.TrimSpace(s))
		check(err)
		ms = append(ms, m)
	}
	writeEnvironment(*out, names, *threads, *reps, *warmup, *participants, *profile, *seed)

	// One-time costs. The ceremony is slow, so it may use all cores. Everything
	// after it uses only the chosen number of threads.
	cores := runtime.NumCPU()
	runtime.GOMAXPROCS(cores)
	setup := newTable(*out, "setup.csv", "system", "m", "setup_threads", "setup", "participants", "constraints",
		"domain_size", "table_columns", "phase1_ms", "phase2_ms", "proving_key_bytes", "verifying_key_bytes")
	var targets []*target
	for _, system := range names {
		for _, m := range ms {
			if *keys != "" {
				t := &target{system: system, m: m, dir: filepath.Join(*keys, fmt.Sprintf("%s_m%d", system, m))}
				var err error
				t.prover, err = systems.LoadProver(system, filepath.Join(t.dir, "device"))
				check(err)
				t.verifier, err = systems.LoadVerifier(system, filepath.Join(t.dir, "gateway"))
				check(err)
				log.Printf("%s, m=%d: keys loaded", system, m)
				targets = append(targets, t)
				continue
			}
			k, err := systems.Setup(system, m, *participants, nil)
			check(err)
			// The STARK has no keys and no phases, only a table.
			// Phase 2 of Groth16 is a ceremony. For PLONK this column is the
			// computation of the keys, which has no secret.
			kind, phase1, phase2 := "quick", "", ""
			columns, people := "", *participants
			if k.Columns > 0 {
				kind, columns, people = "none", strconv.Itoa(k.Columns), 0
			} else if *participants > 0 {
				kind, phase1, phase2 = "ceremony", ms3(k.Phases[0].Time), ms3(k.Phases[1].Time)
			}
			t := &target{system: system, m: m, prover: k.Prover, verifier: k.Verifier,
				dir: filepath.Join(*out, "keys", fmt.Sprintf("%s_m%d", system, m))}
			check(k.Save(filepath.Join(t.dir, "device"), filepath.Join(t.dir, "gateway")))
			setup.row(system, m, cores, kind, people, k.Constraints, k.DomainSize, columns, phase1, phase2,
				size(k.ProvingKey), size(k.VerifyingKey))
			log.Printf("%s, m=%d: keys ready, %d constraints", system, m, k.Constraints)
			targets = append(targets, t)
		}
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
			runs.row(t.system, t.m, *threads, *profile, round, round < *warmup, r.witness, r.solve, r.prove, r.serialize,
				r.parse, r.verify, r.proveCPU, r.verifyCPU, r.proofBytes, r.traffic, r.err)
		}
		if (round+1)%10 == 0 {
			log.Printf("round %d of %d", round+1, *warmup+*reps)
		}
	}
	runs.close()

	// Peak memory. This process must not hold the keys meanwhile, because on the
	// limited device it shares the memory with the measured processes.
	for _, t := range targets {
		t.prover, t.verifier = nil, nil
	}
	debug.FreeOSMemory()
	memory := newTable(*out, "memory.csv", "system", "m", "threads", "profile", "operation", "run", "peak_kb", "error")
	self, err := os.Executable()
	check(err)
	for range *memReps {
		for _, t := range targets {
			for _, op := range []string{"load-prover", "prove", "load-verifier", "verify"} {
				cmd := exec.Command(self, "-child", op, "-system", t.system, "-dir", t.dir, "-threads", strconv.Itoa(*threads))
				cmd.Stderr = os.Stderr
				b, err := cmd.Output()
				peak, failure := strings.TrimSpace(string(b)), ""
				if err != nil { // for example, killed because the memory limit was reached
					peak, failure = "", err.Error()
				}
				memory.row(t.system, t.m, *threads, *profile, op, memory.rows, peak, failure)
			}
		}
	}
	memory.close()
	log.Printf("records written to %s, next: summarize -in %s", *out, filepath.ToSlash(*out))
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
func runChild(op, system, dir string) {
	switch op {
	case "load-prover", "prove":
		p, err := systems.LoadProver(system, filepath.Join(dir, "device"))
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
		v, err := systems.LoadVerifier(system, filepath.Join(dir, "gateway"))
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

func writeEnvironment(out string, names []string, threads, reps, warmup, participants int, profile string, seed uint64) {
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
		"systems": names, "curve": "BLS12-381", "hash": "Poseidon2, width 2, 8 full and 56 partial rounds",
		"stark":           "field KoalaBear, Poseidon2 width 24 with 8 full and 23 partial rounds, FRI settings in stark/rust/src/proof.rs",
		"go_memory_limit": os.Getenv("GOMEMLIMIT"), "stark_target_cpu": rustCPU,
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
	if k == nil {
		return 0
	}
	n, err := k.WriteTo(io.Discard)
	check(err)
	return n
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
