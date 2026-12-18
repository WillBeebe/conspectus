# Conspectus experiment

**Status — experimental, opt-in.** [Catena](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md#conspectus-workspace-checkpoints) tracks the promotion decision. Merging the code leaves observation disabled by default.

Can a second operator verify a leased worker’s result offline, locate an observed byte change across a handoff and reject a substituted history?

## What we have tested

| Exercise | Result | Boundary |
| --- | --- | --- |
| [Linux builder and macOS reviewer](https://github.com/WillBeebe/conspectus/actions/runs/50236144218/job/154937650765) | The reviewer traced byte 19 to byte 8 of the builder’s file, where `3` became `5`. Both processes checked for wrong grants, stale heads and truncated logs. | The two signers shared one CI workflow. The fixture used one writable file. |
| [Nectere worker integration](https://github.com/WillBeebe/nectere/actions/runs/50235648125/job/154935887761) | A real observer signed a controlled worker’s attempts. The runner checked the grant, recorded the pins in the Nexum receipt and rejected a damaged journal on resume. | These tests exercised admission, retries, cancellation and verification with a controlled worker. Live Linux isolation needs a provisioned host. |

[Reproduce the example](README.md#send-the-example-to-another-host) before the independent trial. The CLI supports a parent journal. Nectere currently records a separate activation and terminal observation for each attempt. A retry alone establishes no parent link.

## Next trial — two independent operators

1. **Prepare separate hosts.** Each operator builds the same reviewed revisions, creates a private observer key outside every worker mount and authenticates the other operator’s public key independently. Use disposable workspaces with synthetic data. Exclude concurrent writers and pause writes during each scan.
2. **Check enforcement first.** On a provisioned Linux worker run the [scoped workspace test](https://github.com/WillBeebe/nectere/blob/main/docs/worker-grants.md#verify-on-a-provisioned-linux-host). Record the installed CPU, memory and PID limits. Check that a sibling stays invisible, the permitted input stays read-only and only the intended output can change. Mark unavailable controls as untested.
3. **Run the same task on both hosts.** Pre-create `input` containing `5\n` and `settings` containing `retries=3\n`. Grant read access to `input` and read-write access to `settings` as individual files. Have each worker update the digit in place from the input. Keep the initial and final bytes separately. Confirm that only offset 8 changed, with one byte removed and one inserted. File mode must stay fixed. Compare views and ranges across hosts. Different sessions and keys yield different signed heads.
4. **Verify offline.** Transfer the scoped files and journal. Obtain the expected signer, terminal head and grant through an authenticated channel independent of that transfer. Verify the Nexum receipt and its outcome, then follow the [operator protocol](PROTOCOL.md#check-a-result) with `--grant` and `--root`. Require a completed observation and an accepted task. Check the recorded scope, task, lease and any Fabrica reservation and fence against the issuing system.
5. **Trace a handoff.** On a fresh copy of the first operator’s result, use the [parent flags](PROTOCOL.md#move-between-operators) with the same ordered scopes and a fresh session. Insert `# reviewed\n` at the beginning of `settings`. Trace byte 19 with both journals and their independent pins. It should lead to the first operator’s byte 8. Confirm against the saved bytes.
6. **Repeat with altered evidence.** Use copies of the synthetic fixture. Keep the trusted references fixed except for the value being tested. Preserve the original journals.

| Trial | Required decision |
| --- | --- |
| Valid handoff and matching independent references | Accept only after checking both the evidence and task outcome. |
| Different expected grant, different signer or stale head | Withhold acceptance. |
| Removed checkpoint, truncated log or reordered records | Withhold acceptance. Include an intermediate `checkpoint` in a CLI session to exercise removal. |
| Different starting bytes, mode or ordered scopes | Reject the parent link. |
| Signed failure, cancellation or activation with no terminal record | Withhold acceptance. A failed or cancelled journal can still be authentic. |

Record the revisions, host controls, public signers, session IDs, grant digests, receipt references, terminal heads, expected and observed ranges, rejection results and each operator’s decision. Keep private keys, raw journals and real workspace contents out of public reports. Paths and hashes can disclose information.

**Promotion requires a recorded independent review.** Keep the experiment open if either operator cannot reproduce the result, a negative case passes, controls are unavailable or the evidence is incomplete. Publish a redacted trial report and link it from Catena before proposing Tier 1.

## Boundaries and further work

- A grant describes permission. The host enforces access. An observation cannot establish a read, a particular writer or responsibility for a defect. A scan can miss an edit undone between observations. Multiple changes may produce one range containing unchanged bytes.
- The observer records scoped regular files. Use [the protocol limits](PROTOCOL.md#scope-and-limits) when sizing a run. Measure checkpoint latency, memory use, journal growth and recovery after interruption before expanding the limits.
- Test key rotation, retained head recovery and conflicting parent histories before relying on long chains. Keep the verifier’s trust references independent of the transferred journal.
- File transport remains separate. Evaluate a shared filesystem or Git synchronization only after defining concurrent writer ownership, conflict handling and recovery. This experiment provides neither replication nor a record of every write.
- [Fabrica’s budget controls](https://github.com/WillBeebe/fabrica/blob/main/strict-grants.md) require a provider that mediates each billable call and enforces its reservation. A signed workspace journal cannot enforce model spend.
