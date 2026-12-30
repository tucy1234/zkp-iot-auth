# Builds all programs and puts them into a small image.

# The STARK is a Rust library. Changes in the Go code do not build it again.
FROM rust:1.100 AS stark
WORKDIR /src
COPY stark/rust/ ./
RUN cargo build --release --locked

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=stark /src/target/release/libzkpauth_stark.a stark/rust/target/release/
RUN CGO_ENABLED=1 go build -tags stark,netgo,osusergo -ldflags '-extldflags "-static"' -o /out/ ./cmd/...

FROM scratch
COPY --from=build /out/ /bin/
WORKDIR /work
