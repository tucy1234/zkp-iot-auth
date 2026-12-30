// Command gateway runs the verifier as an HTTP server.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/consensys/gnark/logger"

	"zkpauth/session"
	"zkpauth/systems"
)

func main() {
	logger.Disable()
	system := flag.String("system", systems.Default, systems.Usage)
	data := flag.String("data", "", "folder with the verifying key and the registry (default data/gateway, for other systems for example data/plonk/gateway)")
	listen := flag.String("listen", "127.0.0.1:8080", "address of the server")
	lifetime := flag.Duration("lifetime", 30*time.Second, "how long a nonce stays valid")
	flag.Parse()
	if *data == "" {
		*data = systems.Folder(*system, "gateway")
	}

	verifier, err := systems.LoadVerifier(*system, *data)
	check(err)
	g := session.NewGateway(verifier, *lifetime)

	// Each registered device has one file with its id and c.
	files, err := filepath.Glob(filepath.Join(*data, "registry", "*.json"))
	check(err)
	for _, f := range files {
		b, err := os.ReadFile(f)
		check(err)
		var r struct {
			ID string `json:"id"`
			C  []byte `json:"c"`
		}
		check(json.Unmarshal(b, &r))
		check(g.Register(r.ID, r.C))
		log.Printf("registered device %q, c = %x...", r.ID, r.C[:min(4, len(r.C))])
	}

	log.Printf("gateway listens on %s, proof system %s", *listen, *system)
	server := &http.Server{Addr: *listen, Handler: g.Handler(), ReadTimeout: 30 * time.Second}
	log.Fatal(server.ListenAndServe())
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
