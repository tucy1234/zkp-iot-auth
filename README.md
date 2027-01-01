# ZKP authentication experiment

An IoT device proves that it knows a secret `k` without revealing it.

    c = H(0, k)      registered value, stored by the gateway
    t = H(1, k, n)   answer for the nonce n of this session

Secret: `k`. Public: `c`, `n`, `t`. `H` is Poseidon2, over the field that the proof system
uses (see the comparison below). For the scalability study, the first line is
repeated `m` times. The normal statement is `m = 1`.

## Status

| Part | State |
|---|---|
| Groth16 (gnark v0.16.5): setup, simulation, tests T1 to T7, measurement code | finished |
| PLONK (gnark v0.16.5): the same parts | finished |
| zk-STARK (Plonky3 v0.8.0): the same parts | finished |
| Final measurements of all three | open, need the chosen machine |

## Files

| Folder | Content |
|---|---|
| `auth` | the statement: normal computation (`hash.go`) and circuit (`circuit.go`) |
| `groth16` | Groth16: setup ceremony, prove, verify, key files |
| `plonk` | PLONK: the same functions |
| `stark` | zk-STARK: the same functions; `stark/rust` has the statement, prover and verifier in Rust |
| `proofsystem` | common interface of the proof systems |
| `systems` | selects the proof system by name (`-system`) |
| `session` | device, gateway with nonce table, HTTP messages |
| `attack` | tools of the attacker for the security tests |
| `demo`, `cmd/groth16demo`, `cmd/plonkdemo`, `cmd/starkdemo` | one session in a single program, step by step |
| `cmd/setup`, `cmd/device`, `cmd/gateway` | the simulation |
| `cmd/sectest` | security tests |
| `cmd/bench`, `cmd/summarize` | measurements and their summary |

## The three systems

Every program takes `-system groth16`, `-system plonk` or `-system stark`. Without it, the
program uses Groth16. The device, the gateway and the session protocol are the same for all.

| | Groth16 | PLONK | zk-STARK |
|---|---|---|---|
| Setup | ceremony, second phase again for every changed circuit | one universal ceremony, then keys without secrets | none, there is no secret and no key |
| Size of the statement | 216(m + 2) + 2 constraints, for `m = 1`: 650 | 347(m + 2) + 2 constraints, for `m = 1`: 1043 | table with 241 columns and at least 256 rows, 275 equations for each row |
| Proof | 244 bytes (192 used) | 664 bytes (656 used) | about 180 kB for small `m`, changes a little from proof to proof |
| Field | scalar field of BLS12-381 | scalar field of BLS12-381 | KoalaBear (31 bits) |
| Poseidon2 | width 2, 8 full and 56 partial rounds | the same | width 24, 8 full and 23 partial rounds |
| Default key folder | `data/` | `data/plonk/` | `data/stark/` (only settings) |

The sizes of the statement have different forms, so they do not show which system is faster.
PLONK runs with gnark's option for statistical zero-knowledge, which is off by default.

Notes on the STARK:

- One hash fills one row of the table. The table has at least 256 rows, because the
  zero-knowledge property needs them. The cost is therefore almost the same up to `m = 255`.
- `c`, `t` and `k` are eight numbers of 31 bits, because one number of this field is too
  small for a hash value. The hash is thus not the same instance as in the other two systems.
- Settings: blowup 16, 60 queries, hiding commitments with Keccak-256, challenges of 155 bits.
  Plonky3's own calculation gives 128 bits of security, both conjectured and proven
  (127 bits proven for `m = 1024`). The settings are in `stark/rust/src/proof.rs`.
- It always uses one thread.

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

The STARK is written in Rust. On Windows, use it with Docker, which needs no Rust
installation:

    docker build -t zkpauth .
    docker run --rm zkpauth /bin/starkdemo

The first build takes several minutes. On Linux without Docker, with Rust and gcc:

    cargo build --release --locked --manifest-path stark/rust/Cargo.toml
    go run -tags stark ./cmd/starkdemo

**Simulation with a limited device** (needs Docker Desktop). The device gets half a
processor core and 256 MB of memory:

    docker compose up --build
    docker compose down -v

With PLONK:

    docker compose --env-file plonk.env up --build
    docker compose down -v

With the zk-STARK:

    docker compose --env-file stark.env up --build
    docker compose down -v

Stop the first command with Ctrl+C when the device has finished. The second command
removes the keys and is needed before the next start.

**Tests**

    go test ./...
    go run ./cmd/sectest
    go run ./cmd/sectest -system plonk
    docker run --rm zkpauth /bin/sectest -system stark

The unit tests of the STARK need Rust: `go test -tags stark ./...` and, in `stark/rust`,
`cargo test --release`.

`sectest` shows its table at the end, for PLONK and the STARK after a few minutes. It writes one line per
trial to `results/security/groth16.jsonl`, `plonk.jsonl` or `stark.jsonl`. With `-library-parser`
(Groth16 and PLONK) it only
shows how gnark's own parser reacts to a false length field. That call can crash, which is
the point of it.

Differences between the systems in the tests:

- T3 c (a proof changed into another valid proof) uses a known property of Groth16, so
  the others do not have this row.
- T4 control: if the circuit does not use the nonce, Groth16 accepts the proof for every
  nonce, but PLONK and the STARK reject it. So with these two, the tests would not find this
  mistake.
- T7: the STARK has no curve points. It has other rows instead, for numbers and lengths
  with a second encoding.

## Measurements

CPU time and memory need Linux, so on Windows use Docker:

    docker build -t zkpauth .
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/bench -m "1,4,16"
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/summarize

This measures Groth16. To measure all three in one run in random order, which is the fairest
comparison:

    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/bench -system "groth16,plonk,stark" -m "1,4,16"
    docker run --rm -v ${PWD}/results:/work/results zkpauth /bin/summarize -in results/bench-groth16-plonk-stark

One system alone works too, for example `-system stark` with the records in
`results/bench-stark`.

For the limited device, add `--cpus 0.5 --memory 256m` after `--rm`, and add
`-profile limited -out results/bench-limited` after `/bin/bench`.

To repeat the complete measurement with one command (about 2 to 2.5 hours, new folder
`results/fair`, can be started again after an interruption):

    powershell -ExecutionPolicy Bypass -File scripts\remeasure.ps1

- The Dockerfile compiles the STARK for the processor of the machine that builds the image
  (`RUST_CPU=native`), because Plonky3 uses fast instructions such as AVX2 only if they are
  switched on at build time. gnark finds them by itself. Measurements made before this setting
  existed show the STARK slower than it is. `--build-arg RUST_CPU=x86-64` gives the old build.
- `-keys` uses the keys of an earlier run instead of a new setup, like a device that gets its
  keys in advance. `GOMEMLIMIT` limits the memory of the Go garbage collector.
- With half a processor core, wall times jump because Docker pauses the program. Report
  `prove_cpu_ms` next to `prove_ms`.
- The default is 100 repetitions after 10 warm-up rounds, one thread, one ceremony participant.
- Large `m` needs much time and memory. In trial runs on 4 cores, the Groth16 ceremony with one
  participant took about 40 seconds for `m = 16` and 2.6 minutes for `m = 64`. Expect
  most of an hour for `m = 1024`, where one proof also needs about 0.8 GB of memory.
  The 256 MB device can therefore not run the largest values with Groth16.
  The STARK needed about 130 MB for `m = 1024` in a trial run.
- `-participants 0` replaces the ceremony by a
  one-step setup. Use it for trial runs, not to report setup times.
- Results count only from the machine chosen for the paper, with nothing else running.

## Limits

- All ceremony participants run in one program, and the final random values are local.
  This measures the ceremony but does not give the trust of a real one.
- The registration copies a file. It stands for a trusted channel.
- HTTP without encryption is used on purpose: the protocol must resist an attacker who
  reads and changes messages.
- Prove includes solving the circuit (for the STARK, filling and checking the table). `solve_ms` shows the size of this part.
