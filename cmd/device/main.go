// Command device plays the IoT device.
//
//	device enroll   creates the secret and the registration file (once)
//	device auth     authenticates to the gateway
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/consensys/gnark/logger"

	"zkpauth/session"
	"zkpauth/systems"
)

func main() {
	log.SetFlags(0)
	logger.Disable()
	if len(os.Args) < 2 {
		log.Fatal("usage: device enroll|auth [flags]")
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	id := flags.String("id", "sensor-1", "name of the device")
	system := flags.String("system", systems.Default, systems.Usage)
	data := flags.String("data", "", "folder with the proving key and the secret (default data/device, for other systems for example data/plonk/device)")

	switch os.Args[1] {
	case "enroll":
		registry := flags.String("registry", "", "folder that receives id and c (default: registry in the gateway folder)")
		check(flags.Parse(os.Args[2:]))
		setDefault(data, systems.Folder(*system, "device"))
		setDefault(registry, filepath.Join(systems.Folder(*system, "gateway"), "registry"))
		enroll(*system, *id, *data, *registry)
	case "auth":
		url := flags.String("gateway", "http://127.0.0.1:8080", "address of the gateway")
		count := flags.Int("count", 3, "number of sessions")
		replay := flags.Bool("replay", false, "send every answer twice, as an attacker would")
		check(flags.Parse(os.Args[2:]))
		setDefault(data, systems.Folder(*system, "device"))
		authenticate(*system, *id, *data, *url, *count, *replay)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func setDefault(value *string, to string) {
	if *value == "" {
		*value = to
	}
}

func enroll(system, id, data, registry string) {
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(id) {
		log.Fatal("the id may contain only letters, digits, - and _")
	}
	prover, err := systems.LoadProver(system, data)
	check(err)
	d, err := session.NewDevice(id, prover)
	check(err)

	// The secret stays in the device folder. O_EXCL protects an existing one.
	f, err := os.OpenFile(filepath.Join(data, id+".secret"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	check(err)
	_, err = f.Write(d.Secret())
	check(err)
	check(f.Close())

	// Only id and c go to the gateway. This copy is the trusted channel.
	check(os.MkdirAll(registry, 0o755))
	b, err := json.Marshal(map[string]any{"id": id, "c": d.C})
	check(err)
	check(os.WriteFile(filepath.Join(registry, id+".json"), b, 0o644))
	log.Printf("device %q enrolled, c = %x...", id, d.C[:4])
}

func authenticate(system, id, data, url string, count int, replay bool) {
	prover, err := systems.LoadProver(system, data)
	check(err)
	secret, err := os.ReadFile(filepath.Join(data, id+".secret"))
	check(err)
	d, err := session.LoadDevice(id, secret, prover)
	check(err)
	client := &session.Client{URL: url}
	client.HTTP.Timeout = 30 * time.Second

	failed := false
	for i := 1; i <= count; i++ {
		ch, err := client.Challenge(id)
		check(err)
		start := time.Now()
		answer, err := d.Answer(ch)
		check(err)
		took := time.Since(start).Round(10 * time.Microsecond)
		decision, err := client.Send(answer)
		check(err)
		log.Printf("session %d: nonce %x..., proof %d bytes in %v -> %s",
			i, ch.Nonce[:4], len(answer.Proof), took, text(decision))
		failed = failed || !decision.Accepted

		if replay {
			decision, err := client.Send(answer)
			check(err)
			log.Printf("           same answer again -> %s", text(decision))
			failed = failed || decision.Accepted
		}
	}
	if failed {
		log.Fatal("unexpected decision")
	}
}

func text(d session.Decision) string {
	if d.Accepted {
		return "ACCEPTED"
	}
	return "REJECTED by " + d.DecidedBy
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
