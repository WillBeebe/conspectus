<p align="center">
  <strong>◇</strong>
</p>

<h1 align="center">Conspectus</h1>

<p align="center">
  <em>con·spec·tus</em> (Lat. “view”) — <strong>Follow every changed byte across a leased workspace handoff.</strong><br />
  Signed checkpoint observer for workspace grants across <a href="https://catena.fyi/#collection">Catena</a>, <a href="https://fabrica.fyi/">Fabrica</a>, <a href="https://nectere.fyi/">Nectere</a>, and <a href="https://nexum.fyi/">Nexum</a>.
</p>

<p align="center">
  <a href="https://catena.fyi/engineering.html">Blueprints</a> ·
  <a href="EXPERIMENT.md">Experiment Status</a> ·
  <a href="PROTOCOL.md">Operator Protocol</a> ·
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#conspectus-workspace-checkpoints">Roadmap</a> ·
  <a href="https://github.com/WillBeebe/comlink">Comlink</a> ·
  <a href="https://fari.fyi/">Fari</a>
</p>

---

Conspectus lets a second operator check what changed in a leased workspace and follow a byte across a handoff.

> [!NOTE]
> **Experiment** · **[Apache-2.0](LICENSE)** · Go `1.26` on Linux (`openat2`) or macOS; multi-process handoff example backed by Go and Fari 4 policies. Currently has no standalone website (tracked in [catena.fyi/#collection](https://catena.fyi/#collection)). Format and CLI remain experimental without an independent third-party audit.

A builder changes `retries=3` to `retries=5`. A reviewer on a separate copy inserts `# reviewed` and a newline at the top. Byte 19 of the final file now holds the digit. With both signed journals, Conspectus traces that byte back to the builder's replacement at byte 8. If the reviewer starts with a different file, the handoff fails.

See [experiment status and next steps](EXPERIMENT.md) for the evidence so far, the two-operator trial and the criteria for promotion.

## Try it locally

Use Go 1.26 on Linux with `openat2` support or on macOS.

```sh
git clone https://github.com/WillBeebe/conspectus.git
cd conspectus
go run ./cmd/conspectus demo
```

Look for `substitution_rejected: true`, two verified heads and a trace with agent `builder`, offset 8, one byte removed and one inserted. To run the same workflow through separate observer processes, including checks for a wrong grant, stale head and truncated journal, run the Go handoff example (zero Python):

```sh
go build -o ./bin/conspectus ./cmd/conspectus
go run ./examples/handoff ./bin/conspectus
```

[The example](examples/handoff/main.go) generates independent keys and temporary workspaces on one host. Each operator can verify a journal offline. File transfer and the exchange of trusted reference values happen separately.

### Send the example to another host

On the builder, run the following command. It creates a new directory containing only `settings` and `builder.jsonl`. Save the printed public signer and head separately.

```sh
go run ./examples/handoff ./bin/conspectus --send ./transfer
```

On the reviewer, build the same revision and copy the two files into a new `transfer` directory. Set `SIGNER` and `HEAD` from the trusted sender through an independent channel. The recipient restores the example file's 0600 mode and checks the builder's grant and view before editing.

```sh
go run ./examples/handoff ./bin/conspectus --receive ./transfer --signer "$SIGNER" --head "$HEAD"
```

[CI](.github/workflows/check.yml) runs the sender on Linux and the reviewer on macOS. The artifact carries the synthetic files and job outputs carry the pins. Both jobs trust the same workflow. The roadmap calls for a separate trial with independent operators.

## Where it fits

| Component | Responsibility |
| --- | --- |
| [Fabrica](https://github.com/WillBeebe/fabrica/blob/main/strict-grants.md) | Admit a request against compute capacity, workspace permissions and model budgets. |
| [Nectere](https://github.com/WillBeebe/nectere/blob/main/docs/worker-grants.md) | Mount the permitted paths for a Linux lease worker. With observation enabled, wait for activation and verify the final journal before accepting a result. |
| [Nexum](https://github.com/WillBeebe/nexum) | Bind the task and worker grant to a signed handoff. Nectere includes the observer's public key and terminal digest in its assessment. |
| Conspectus | Observe the scoped regular files and sign the ordered checkpoints. Verify the resulting evidence independently. |

The integration is opt-in on Nectere’s main branch. The CLI also works on its own. Run it on the trusted host, outside the worker's authority. Keep a private workspace per writer and stop writes during capture. The host provides isolation and must exclude other writers throughout an attempt.

### Run the Nectere integration test

From this checkout, build the CLI as above and use a sibling checkout of [Nectere main](https://github.com/WillBeebe/nectere). These tests use a controlled worker with the real observer, Fabrica admission and signed Nexum receipts.

```sh
observer="$(pwd -P)/bin/conspectus"
GOWORK=off NECTERE_TEST_CONSPECTUS_BIN="$observer" go -C ../nectere test -race -count=1 -run '^TestConspectus' ./internal/engine
```

The [runner guide](https://github.com/WillBeebe/nectere/blob/main/docs/conspectus.md) covers setup, a sample task and recovery. The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#conspectus-workspace-checkpoints) requires an independent two-host trial before promotion.

## What the evidence says

- A grant states what is permitted. It cannot establish that a worker read a file. A signature identifies the observer's key. It cannot identify which process wrote a byte.
- Each snapshot covers regular file paths, permission bits, lengths and SHA-256 digests. Empty directories, timestamps, extended attributes and file ownership are outside the view. A change that disappears between observations is invisible.
- For each changed file the observer removes the common prefix and suffix to locate one replacement. Two edits in the same interval can leave unchanged bytes inside that range. A trace finds the latest observed replacement covering the requested offset, or the earliest supplied activation. It cannot assign responsibility for a defect.
- Protect both the journal and its reference values. Paths, identifiers, lengths and digests can disclose information. The observer holds file bytes in memory and omits them from the journal. A verifier needs the original bytes to check the actual diff independently.
- Retain the expected public key and final digest through an authenticated channel independent of the log. Replacing both the log and its reference values would allow substitution. The observer relies on the host clock and the host's account of the grant.

See the [operator protocol](PROTOCOL.md) for key setup, checkpoints, handoffs, limits and verification. The [Go API](observer.go) supports arbitrarily many independently verified handoffs in newest-first order.

## Development

```sh
go mod verify
go mod tidy -diff
go vet ./...
go test -race ./...
```

The journal format and CLI are experimental. [Apache 2.0](LICENSE).

---

## Part of the Catena Ecosystem

[00 · Catena](https://catena.fyi/) · [01 · Comlink](https://comlink.fyi/) · [02 · Nexum](https://nexum.fyi/) · [03 · Fari / faric](https://fari.fyi/) · [04 · Nectere](https://nectere.fyi/) · [Engineering](https://catena.fyi/engineering.html) · [Roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)
