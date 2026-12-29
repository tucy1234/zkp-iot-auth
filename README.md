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
| PLONK (gnark v0.16.5): the same parts | finished |
| Final measurements | open, need the chosen machine |
| zk-STARK (Plonky3) | not started |

## Files

| Folder | Content |
|---|---|
| `auth` | the statement: normal computation (`hash.go`) and circuit (`circuit.go`) |
| `groth16` | Groth16: setup ceremony, prove, verify, key files |
| `plonk` | PLONK: the same functions |
| `proofsystem` | common interface of the proof systems |
| `systems` | selects the proof system by name (`-system`) |
| `session` | device, gateway with nonce table, HTTP messages |
| `attack` | tools of the attacker for the security tests |
| `demo`, `cmd/groth16demo`, `cmd/plonkdemo` | one session in a single program, step by step |
| `cmd/setup`, `cmd/device`, `cmd/gateway` | the simulation |
| `cmd/sectest` | security tests |
| `cmd/bench`, `cmd/summarize` | measurements and their summary |

## Groth16 and PLONK

Every program takes `-system groth16` or `-system plonk`. Without it, the program uses
Groth16. The statement, the device, the gateway and the messages are the same for both.

| | Groth16 | PLONK |
|---|---|---|
| Setup | ceremony, second phase again for every changed circuit | one universal ceremony, then keys without secrets |
| Constraints | 216(m + 2) + 2, for `m = 1`: 650 | 347(m + 2) + 2, for `m = 1`: 1043 |
| Proof | 244 bytes (192 used) | 664 bytes (656 used) |
| Default key folder | `data/` | `data/plonk/` |

The constraints of the two systems have different forms, so the two numbers do not show
which system is faster. PLONK runs with gnark's option for statistical zero-knowledge,
which is off by default.

## Run it on Windows

Install Go from https://go.dev/dl/ (`.msi`) and open PowerShell in this folder.
The first run downloads the libraries.

**Short demo**

    go run ./cmd/groth16demo
    go run ./cmd/plonkdemo

**Simulation without Docker.** Run once:

    go run ./cmd/setup
    go run ./cmd/device enroll

Then start the gateway, and use a second PowerShell window for the device:

    go run ./cmd/gateway
    go run ./cmd/device auth -replay

The same with PLONK (stop the first gateway with Ctrl+C before):

    go run ./cmd/setup -system plonk
    go run ./cmd/device enroll -system plonk
    go run ./cmd/gateway -system plonk
    go run ./cmd/device auth -system plonk -replay

To start again from zero, delete the folder `data`.

**Simulation with a limited device** (needs Docker Desktop). The device gets half a
processor core and 256 MB of memory:

    docker compose up --build
    docker compose down -v

With PLONK:

    docker compose --env-file plonk.env up --build
    docker compose down -v

Stop the first command with Ctrl+C when the device has finished. The second command
removes the keys and is needed before the next start.

**Tests**

    go test ./...
    go run ./cmd/sectest
    go run ./cmd/sectest -system plonk

`sectest` shows its table at the end, for PLONK after a few minutes. It writes one line per
trial to `results/security/groth16.jsonl` or `plonk.jsonl`. With `-library-parser` it only
shows how gnark's own parser reacts to a false length field. That call can crash, which is
the point of it.

Differences between the systems in the tests:

- T3 c (a proof changed into another valid proof) uses a known property of Groth16, so
  PLONK does not have this row.
- T4 control: if the circuit does not use the nonce, Groth16 accepts the proof for every
  nonce, but PLONK rejects it. So with PLONK, these tests would not find this mistake.

## Measurements

CPU time and memory need Linux, so on Windows use Docker:

    docker build -t zkpauth .
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/bench -m "1,4,16"
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/summarize

For PLONK, add `-system plonk` after `/bin/bench`, and read the result with
`/bin/summarize -in results/bench-plonk`. With `-system "groth16,plonk"`, both are measured
in one run in random order, which is the fairest comparison. The records are then in
`results/bench-groth16-plonk`.

For the limited device, add `--cpus 0.5 --memory 256m` after `--rm`, and add
`-profile limited -out results/bench-limited` after `/bin/bench`.

- The default is 100 repetitions after 10 warm-up rounds, one thread, one ceremony participant.
- Large `m` needs much time and memory. In trial runs on 4 cores, the Groth16 ceremony with one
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
