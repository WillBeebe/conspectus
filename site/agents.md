# Try Conspectus locally

Follow every changed byte across a leased workspace handoff with signed checkpoints.

- Source: https://github.com/WillBeebe/conspectus
- Website: https://catena.fyi/conspectus/
- Collection: https://catena.fyi/ (Catena 1.0 distributed cognitive architecture)

## Requirements

Go 1.26 or newer on Linux (`openat2`) or macOS. Single external dependency: `golang.org/x/sys`.

## Run the demo

```sh
git clone https://github.com/WillBeebe/conspectus.git
cd conspectus
go run ./cmd/conspectus demo
```

Look for `substitution_rejected: true`, two verified heads, and a trace returning agent `builder`, offset `8`, one byte removed and one inserted.

## Run the multi-process handoff example

```sh
go build -o ./bin/conspectus ./cmd/conspectus
go run ./examples/handoff ./bin/conspectus
```

## Transfer between two hosts

On the builder:

```sh
go run ./examples/handoff ./bin/conspectus --send ./transfer
```

On the reviewer (with `SIGNER` and `HEAD` obtained through an independent channel):

```sh
go run ./examples/handoff ./bin/conspectus --receive ./transfer --signer "$SIGNER" --head "$HEAD"
```

## Verify and test

```sh
go mod verify
go mod tidy -diff
go vet ./...
GOOS=darwin go vet ./...
go test -race ./...
```

## Limits

Conspectus is experimental and has not received an independent third-party audit. A grant states what is permitted; the host enforces access. Keep private observer keys outside every worker mount, stop writes during capture, and pin expected public keys and terminal heads independently of the transferred journal.
