# Builds all programs and puts them into a small image.

# The STARK is a Rust library. Changes in the Go code do not build it again.
#
# Plonky3 uses the fast instructions of the processor (AVX2, AVX-512) only if they are
# switched on when it is compiled. gnark finds them by itself when it runs. Without this
# setting, the STARK would be measured without them and the other two systems with them.
# "native" is the processor that builds the image, so build it where it runs.
# The old build: docker build --build-arg RUST_CPU=x86-64 -t zkpauth:old .
ARG RUST_CPU=native

FROM rust:1.100 AS stark
ARG RUST_CPU
WORKDIR /src
COPY stark/rust/ ./
RUN RUSTFLAGS="-C target-cpu=${RUST_CPU}" cargo build --release --locked
RUN rustc -C target-cpu=${RUST_CPU} --print cfg | grep target_feature > /cpu-features.txt

FROM golang:1.27 AS build
ARG RUST_CPU
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=stark /src/target/release/libzkpauth_stark.a stark/rust/target/release/
RUN CGO_ENABLED=1 go build -tags stark,netgo,osusergo -ldflags "-X main.rustCPU=${RUST_CPU} -extldflags '-static'" -o /out/ ./cmd/...

FROM scratch
COPY --from=build /out/ /bin/
COPY --from=stark /cpu-features.txt /
WORKDIR /work
