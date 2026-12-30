// Command setup runs the ceremony of a proof system and writes the two keys.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/consensys/gnark/logger"

	"zkpauth/systems"
)

func main() {
	log.SetFlags(0)
	logger.Disable()
	system := flag.String("system", systems.Default, systems.Usage)
	m := flag.Int("m", 1, "length of the hash chain (1 = normal statement)")
	participants := flag.Int("participants", 2, "participants in the ceremony")
	device := flag.String("device", "", "folder of the device (proving key) (default data/device, for other systems for example data/plonk/device)")
	gateway := flag.String("gateway", "", "folder of the gateway (verifying key) (default data/gateway, for other systems for example data/plonk/gateway)")
	transcript := flag.String("transcript", "", "folder for the record of the ceremony (default data/ceremony, for other systems for example data/plonk/ceremony)")
	flag.Parse()
	check(systems.Check(*system))
	for name, folder := range map[string]*string{"device": device, "gateway": gateway, "ceremony": transcript} {
		if *folder == "" {
			*folder = systems.Folder(*system, name)
		}
	}
	if *participants < 1 {
		log.Fatal("the ceremony needs at least one participant")
	}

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
	keys, err := systems.Setup(*system, *m, *participants, save)
	check(err)
	check(keys.Save(*device, *gateway))

	b, err := json.MarshalIndent(keys.Report, "", "  ")
	check(err)
	check(os.WriteFile(filepath.Join(*transcript, "report.json"), b, 0o644))
	if keys.ProvingKey == nil {
		log.Printf("%s needs no ceremony and has no keys: table with %d rows and %d columns", *system, keys.DomainSize, keys.Columns)
		log.Printf("settings of the device in %s, of the gateway in %s", *device, *gateway)
		return
	}
	log.Printf("%s setup finished: %d participants, %d constraints", *system, *participants, keys.Constraints)
	for _, p := range keys.Phases {
		log.Printf("%-23s %v", p.Name+":", p.Time)
	}
	log.Printf("proving key in %s, verifying key in %s", *device, *gateway)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
