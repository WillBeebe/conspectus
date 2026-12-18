# Operator protocol v1

## Start a session

Choose canonical absolute paths. Keep the operator's key and each new journal outside the workspace and all worker mounts. The immediate state directory must be owned by the operator with mode 0700. Use a different key for each independent signer.

```sh
umask 077
state="$HOME/.local/state/conspectus"
install -d -m 700 "$state"
./bin/conspectus keygen --key "$state/observer.key"
```

Save the public signer from stdout independently. Generate the key once. The raw Ed25519 seed must remain private, mode 0600 or 0400. The CLI creates new files exclusively. Never send the key to a worker or reviewer.

```sh
./bin/conspectus observe --key "$state/observer.key" \
  --journal "$state/attempt-1.jsonl" --root "$WORKSPACE"
```

Send a binding on stdin as one JSON line. Replace the example digest with the authenticated worker grant digest. Optional fields include `run`, `node`, `task`, `protocol`, `generation` and the pair `reservation` and `fence`.

```json
{"session":"attempt-1","agent":"builder","grant":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","scopes":[{"kind":"file","path":"settings","access":"read_write"}]}
```

1. Wait for an `activate` acknowledgement and check the expected signer before starting the worker. Every acknowledgement includes `event`, `sequence`, `signer` and `head`. The observer syncs the journal before replying.
2. At a quiet point send `{"event":"checkpoint"}` and wait for the reply. Repeat as needed.
3. After stopping the worker send a single terminal event, either `{"event":"complete"}`, `{"event":"failed"}` or `{"event":"cancelled"}`. Require the matching acknowledgement and a successful observer exit. Keep the final head with the signer in a trusted receipt.
4. On error, missing acknowledgement or premature EOF, withhold acceptance and preserve the journal. Start a fresh attempt with a new session ID and journal. There is no automatic rollback or append after a crash.

## Check a result

Obtain the expected signer, head and grant from trusted records. Compare the recorded binding with the issuing system's task, worker and exact scopes. The verifier checks the supplied grant digest for equality. The issuer remains responsible for authorizing that grant.

```sh
./bin/conspectus verify --journal "$JOURNAL" --signer "$SIGNER" \
  --head "$HEAD" --grant "$GRANT" --root "$WORKSPACE"
./bin/conspectus trace --journal "$JOURNAL" --signer "$SIGNER" \
  --head "$HEAD" --grant "$GRANT" --path settings --offset 8
```

Omit `--root` for offline verification without comparing the current files. Verification authenticates all terminal states. Require `event == "complete"` for a successful handoff and check the scheduler's acceptance separately. Trace offsets count bytes from zero in the final file. The returned offset is relative to the reported observation.

## Move between operators

Transfer the scoped files with modes preserved and the prior journal by an appropriate channel. Verify the previous grant, terminal state and file view before starting the next worker. Add all three flags below to the receiving `observe` command and to `verify` or `trace` when checking the link.

```sh
--parent-journal "$PREVIOUS" --parent-signer "$PREVIOUS_SIGNER" --parent-head "$PREVIOUS_HEAD"
```

The receiver needs a fresh session, an identical ordered list of scopes and an initial view matching the completed parent. The signer and grant may change. Verification without parent flags establishes only the supplied journal. For longer chains, call Go's `Verify` for each pinned journal and pass the histories to `Trace` newest first.

## Scope and limits

Scopes are literal relative paths with kind `file`, `directory` or `repo` and access `read` or `read_write`. An explicit `[]` selects nothing. A directory or repo at `.` includes everything under the workspace, including Git metadata. Prefer a small scope. Changes to read-only files invalidate an observation. The observer rejects overlapping scopes, symbolic links, multiply linked regular files and special files. Capture is a scan. It requires a stable workspace for each checkpoint.

Each scan allows 1,024 scopes, 16,384 entries including directories, 64 MiB of file contents, 4 MiB of manifest path bytes and 64 components per path. A journal allows 4,096 records and 64 MiB. A request must fit on one line under 1 MiB.

## Encoding

[Wire types](types.go) use Go's compact `encoding/json` encoding, including field order, escaping and omitted fields. Hex is lowercase. Each envelope ends in one LF. Domain strings below end in a single zero byte.

- Sign the domain `conspectus/record/v1` followed by the encoded record with Ed25519.
- Hash the domain `conspectus/head/v1` followed by the complete encoded envelope excluding LF with SHA-256. The next record names this digest in `previous`.
- Hash the domain `conspectus/view/v1` followed by the JSON array of file descriptors sorted by path with SHA-256. An empty view uses `[]`. Individual file digests are plain SHA-256 over the file bytes.

The activation includes the binding, optional parent pin and initial manifest. Subsequent records carry ordered changes. [Verification](journal.go) reconstructs each view and checks signatures, sequence, ordering, scope, sizes, change ranges and the independently pinned terminal head.
