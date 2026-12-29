// Command setup runs the Groth16 ceremony and writes the two keys.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/consensys/gnark/logger"

	"zkpauth/groth16"
)

func main() {
	log.SetFlags(0)
	logger.Disable()
	m := flag.Int("m", 1, "length of the hash chain (1 = normal statement)")
	participants := flag.Int("participants", 2, "participants in each phase of the ceremony")
	device := flag.String("device", "data/device", "folder of the device (proving key)")
	gateway := flag.String("gateway", "data/gateway", "folder of the gateway (verifying key)")
	transcript := flag.String("transcript", "data/ceremony", "folder for the record of the ceremony")
	flag.Parse()

	check(os.MkdirAll(*transcript, 0o755))
	save := func(name string, data io.WriterTo) error {
		f, err := os.Create(filepath.Join(*transcript, name))
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = data.WriteTo(f)
		return err
	}
	prover, verifier, report, err := groth16.Setup(*m, *participants, save)
	check(err)
	check(prover.Save(*device))
	check(verifier.Save(*gateway))

	b, err := json.MarshalIndent(report, "", "  ")
	check(err)
	check(os.WriteFile(filepath.Join(*transcript, "report.json"), b, 0o644))
	log.Printf("ceremony finished: %d participants, %d constraints", report.Participants, report.Constraints)
	log.Printf("phase 1 (general):      %v", report.Phase1)
	log.Printf("phase 2 (this circuit): %v", report.Phase2)
	log.Printf("proving key in %s, verifying key in %s", *device, *gateway)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
