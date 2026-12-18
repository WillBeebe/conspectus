"""Run two independent observer processes with fresh keys and separate workspaces."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

cli = sys.argv[1] if len(sys.argv) > 1 else "conspectus"


def invoke(*args, reject=False):
    result = subprocess.run([cli, *args], text=True, capture_output=True, timeout=15)
    if reject:
        if result.returncode == 0:
            raise RuntimeError("accepted substituted evidence")
        return
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


def pins(journal, ack, parent=False):
    prefix = "--parent-" if parent else "--"
    return [prefix + "journal", journal, prefix + "signer", ack["signer"],
            prefix + "head", ack["head"]]


def send(process, message):
    print(json.dumps(message), file=process.stdin, flush=True)
    event = process.stdout.readline()
    if not event:
        raise RuntimeError("observer exited without an acknowledgement")
    return json.loads(event)


def run(base, name, before, after, parent=()):
    root = base / name
    root.mkdir(mode=0o700)
    target = root / "settings"
    target.write_bytes(before)
    target.chmod(0o600)
    key = base / (name + ".key")
    journal = base / (name + ".jsonl")
    signer = invoke("keygen", "--key", key)["signer"]
    # In Nectere the worker lease supplies this digest.
    grant = hashlib.sha256(("example " + name).encode()).hexdigest()
    with subprocess.Popen(
        [cli, "observe", "--key", key, "--journal", journal, "--root", root, *parent],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as process:
        initial = send(process, {
            "session": "run-" + name, "agent": name, "grant": grant,
            "scopes": [{"path": "settings", "kind": "file", "access": "read_write"}]
        })
        if initial["signer"] != signer or initial["event"] != "activate":
            raise RuntimeError("unexpected signer or activation")
        target.write_bytes(after)
        final = send(process, {"event": "complete"})
        if process.wait(timeout=15) or final["signer"] != signer or final["event"] != "complete":
            raise RuntimeError("unconfirmed observation")
    verify = ["verify", *pins(journal, final), *parent]
    invoke(*verify, "--grant", grant, "--root", root)
    invoke(*verify, "--grant", "f" * 64, reject=True)
    invoke("verify", *pins(journal, initial), reject=True)
    partial = base / (name + "-partial.jsonl")
    partial.write_bytes(journal.read_bytes().splitlines(keepends=True)[0])
    invoke("verify", *pins(partial, final), reject=True)
    return journal, final


with tempfile.TemporaryDirectory() as folder:
    base = Path(folder).resolve()
    base.chmod(0o700)
    raw = b"retries=3\n"
    edited = b"retries=5\n"
    first, builder = run(base, "builder", raw, edited)
    # Transfer only the journal and the scoped bytes. In production retain
    # signer and terminal digest independently of the transferred copy.
    received = base / "received.jsonl"
    shutil.copyfile(first, received)
    parent = pins(received, builder, parent=True)
    second, reviewer = run(base, "reviewer", edited, b"# reviewed\n" + edited, parent)
    trace = invoke("trace", *pins(second, reviewer), *parent,
                   "--path", "settings", "--offset", "19")
    if trace["agent"] != "builder" or trace["offset"] != 8:
        raise RuntimeError("incorrect origin")
    print("Verified both handoffs. Rejected wrong grants, stale heads and truncated logs.")
    print("settings byte 19 maps to builder byte 8, where 3 became 5.")
