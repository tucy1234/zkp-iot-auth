# ZKP authentication experiment

An IoT device proves that it knows a secret `k` without revealing it.

    c = H(0, k)      registered value, stored by the gateway
    t = H(1, k, n)   answer for the nonce n of this session

Secret: `k`. Public: `c`, `n`, `t`. `H` is Poseidon2 over the scalar field of BLS12-381
(width 2, 8 full and 56 partial rounds). For the scalability study, the first line is
repeated `m` times. The normal statement is `m = 1`.

## Status

| Part | State |
|---|---|
| Groth16 (gnark v0.16.5): setup, simulation, tests T1 to T7, measurement code | finished |
| Final Groth16 measurements | open, need the chosen machine |
| PLONK (gnark), zk-STARK (Plonky3) | not started |

## Files

| Folder | Content |
|---|---|
| `auth` | the statement: normal computation (`hash.go`) and circuit (`circuit.go`) |
| `groth16` | setup ceremony, prove, verify, key files |
| `proofsystem` | common interface that PLONK and the STARK will also use |
| `session` | device, gateway with nonce table, HTTP messages |
| `attack` | tools of the attacker for the security tests |
| `cmd/groth16demo` | one session in a single program, step by step |
| `cmd/setup`, `cmd/device`, `cmd/gateway` | the simulation |
| `cmd/sectest` | security tests |
| `cmd/bench`, `cmd/summarize` | measurements and their summary |

## Run it on Windows

Install Go from https://go.dev/dl/ (`.msi`) and open PowerShell in this folder.
The first run downloads the libraries.

**Short demo**

    go run ./cmd/groth16demo

**Simulation without Docker.** Run once:

    go run ./cmd/setup
    go run ./cmd/device enroll

Then start the gateway, and use a second PowerShell window for the device:

    go run ./cmd/gateway
    go run ./cmd/device auth -replay

To start again from zero, delete the folder `data`.

**Simulation with a limited device** (needs Docker Desktop). The device gets half a
processor core and 256 MB of memory:

    docker compose up --build
    docker compose down -v

Stop the first command with Ctrl+C when the device has finished. The second command
removes the keys and is needed before the next start.

**Tests**

    go test ./...
    go run ./cmd/sectest

`sectest` writes one line per trial to `results/security/groth16.jsonl`. With
`-library-parser` it only shows how gnark's own parser reacts to a false length field.
That call can crash, which is the point of it.

## Measurements

CPU time and memory need Linux, so on Windows use Docker:

    docker build -t zkpauth .
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/bench -m "1,4,16"
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/summarize

For the limited device, add `--cpus 0.5 --memory 256m` after `--rm`, and add
`-profile limited -out results/bench-limited` after `/bin/bench`.

- The default is 100 repetitions after 10 warm-up rounds, one thread, one ceremony participant.
- Large `m` needs much time and memory. In trial runs on 4 cores, the ceremony with one
  participant took about 40 seconds for `m = 16` and 2.6 minutes for `m = 64`. Expect
  most of an hour for `m = 1024`, where one proof also needs about 0.8 GB of memory.
  The 256 MB device can therefore not run the largest values.
- `-participants 0` replaces the ceremony by a
  one-step setup. Use it for trial runs, not to report setup times.
- Results count only from the machine chosen for the paper, with nothing else running.

## Limits

- All ceremony participants run in one program, and the final random values are local.
  This measures the ceremony but does not give the trust of a real one.
- The registration copies a file. It stands for a trusted channel.
- HTTP without encryption is used on purpose: the protocol must resist an attacker who
  reads and changes messages.
- Prove includes solving the circuit. `solve_ms` shows the size of this part.
