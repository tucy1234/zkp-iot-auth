// Command summarize reads the raw records of bench and prints the median, the
// interquartile range and a 95% bootstrap confidence interval of the median.
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

func main() {
	log.SetFlags(0)
	in := flag.String("in", "results/bench", "folder with the records")
	resamples := flag.Int("resamples", 10000, "bootstrap resamples")
	flag.Parse()

	f, err := os.Create(filepath.Join(*in, "summary.csv"))
	check(err)
	defer f.Close()
	out := csv.NewWriter(f)
	check(out.Write([]string{"system", "m", "metric", "n", "median", "q1", "q3", "ci_low", "ci_high"}))

	excluded := 0
	keep := func(r map[string]string) bool {
		if r["warmup"] == "true" {
			return false
		}
		if r["error"] != "" {
			excluded++
			return false
		}
		return true
	}
	runs := read(filepath.Join(*in, "runs.csv"), keep)
	memory := read(filepath.Join(*in, "memory.csv"), keep)

	fmt.Printf("%-8s %6s %-22s %5s %12s %25s %25s\n", "system", "m", "metric", "n", "median", "quartiles", "95% CI of median")
	report := func(k key, metric string, x []float64) {
		slices.Sort(x)
		med, q1, q3 := quantile(x, .5), quantile(x, .25), quantile(x, .75)
		lo, hi := bootstrap(x, *resamples)
		fmt.Printf("%-8s %6d %-22s %5d %12.3f %12.3f %12.3f %12.3f %12.3f\n", k.system, k.m, metric, len(x), med, q1, q3, lo, hi)
		row := []string{k.system, strconv.Itoa(k.m), metric, strconv.Itoa(len(x))}
		for _, v := range []float64{med, q1, q3, lo, hi} {
			row = append(row, strconv.FormatFloat(v, 'f', 4, 64))
		}
		check(out.Write(row))
	}
	metrics := []string{"witness_ms", "solve_ms", "prove_ms", "serialize_ms", "parse_ms", "verify_ms",
		"prove_cpu_ms", "verify_cpu_ms", "proof_bytes", "traffic_bytes"}
	for _, k := range keys(runs) {
		for _, metric := range metrics {
			report(k, metric, column(runs[k], metric))
		}
		byOp := map[string][]map[string]string{}
		for _, r := range memory[k] {
			byOp[r["operation"]] = append(byOp[r["operation"]], r)
		}
		for _, op := range []string{"load-prover", "prove", "load-verifier", "verify"} {
			if len(byOp[op]) > 0 {
				report(k, "peak_kb:"+op, column(byOp[op], "peak_kb"))
			}
		}
	}
	out.Flush()
	check(out.Error())
	fmt.Printf("\nfailed repetitions, not included: %d\n", excluded)
}

type key struct {
	system string
	m      int
}

func read(path string, keep func(map[string]string) bool) map[key][]map[string]string {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	check(err)
	groups := map[key][]map[string]string{}
	for _, row := range rows[1:] {
		r := map[string]string{}
		for i, name := range rows[0] {
			r[name] = row[i]
		}
		if keep(r) {
			m, err := strconv.Atoi(r["m"])
			check(err)
			k := key{r["system"], m}
			groups[k] = append(groups[k], r)
		}
	}
	return groups
}

func keys(g map[key][]map[string]string) []key {
	var ks []key
	for k := range g {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b key) int {
		if a.system != b.system {
			if a.system < b.system {
				return -1
			}
			return 1
		}
		return a.m - b.m
	})
	return ks
}

func column(rows []map[string]string, name string) []float64 {
	x := make([]float64, len(rows))
	for i, r := range rows {
		var err error
		x[i], err = strconv.ParseFloat(r[name], 64)
		check(err)
	}
	return x
}

// quantile interpolates between the two nearest values of the sorted list.
func quantile(x []float64, q float64) float64 {
	p := q * float64(len(x)-1)
	i := int(math.Floor(p))
	if i+1 >= len(x) {
		return x[len(x)-1]
	}
	return x[i] + (p-float64(i))*(x[i+1]-x[i])
}

// bootstrap draws new samples from x and returns the middle 95% of their medians.
func bootstrap(x []float64, resamples int) (lo, hi float64) {
	rng := rand.New(rand.NewPCG(1, 2)) // fixed, so the summary is reproducible
	medians := make([]float64, resamples)
	sample := make([]float64, len(x))
	for i := range medians {
		for j := range sample {
			sample[j] = x[rng.IntN(len(x))]
		}
		slices.Sort(sample)
		medians[i] = quantile(sample, .5)
	}
	slices.Sort(medians)
	return quantile(medians, .025), quantile(medians, .975)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
