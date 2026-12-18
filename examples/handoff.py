"""Run two independent observer processes with fresh keys and separate workspaces."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("cli", nargs="?", default="conspectus")
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--send", type=Path, help="export a synthetic handoff to a new directory")
mode.add_argument("--receive", type=Path, help="import the synthetic handoff")
parser.add_argument("--signer")
parser.add_argument("--head")
args = parser.parse_args()
if args.receive and not (args.signer and args.head):
    parser.error("--receive needs both --signer and --head")
if not args.receive and (args.signer or args.head):
    parser.error("pins require --receive")
cli = args.cli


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


def example_grant(name):
    # In Nectere the worker lease supplies this digest.
    return hashlib.sha256(("example " + name).encode()).hexdigest()


def run(base, name, before, after, parent=()):
    root = base / name
    root.mkdir(mode=0o700)
    target = root / "settings"
    target.write_bytes(before)
    target.chmod(0o600)
    key = base / (name + ".key")
    journal = base / (name + ".jsonl")
    signer = invoke("keygen", "--key", key)["signer"]
    grant = example_grant(name)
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


def export_builder(base, dest):
    first, builder = run(base, "builder", b"retries=3\n", b"retries=5\n")
    dest.mkdir(mode=0o700)
    # Export only the public example file and journal. Never copy the key.
    shutil.copyfile(first, dest / "builder.jsonl")
    shutil.copyfile(base / "builder" / "settings", dest / "settings")
    return builder


def review(base, source, builder):
    received = source / "builder.jsonl"
    grant = example_grant("builder")
    checked = invoke("verify", *pins(received, builder), "--grant", grant)
    if checked["event"] != "complete":
        raise RuntimeError("incomplete handoff")
    edited = (source / "settings").read_bytes()
    # run() restores the fixture's private mode. The receiving observer
    # checks those permissions and the contents before signing activation.
    parent = pins(received, builder, parent=True)
    second, reviewer = run(base, "reviewer", edited, b"# reviewed\n" + edited, parent)
    if reviewer["signer"] == builder["signer"]:
        raise RuntimeError("expected distinct signers")
    trace = invoke("trace", *pins(second, reviewer), *parent,
                   "--path", "settings", "--offset", "19")
    if trace["agent"] != "builder" or trace["offset"] != 8 or trace["head"] != builder["head"]:
        raise RuntimeError("incorrect origin")
    print("Verified both sessions. Rejected wrong grants, stale heads and truncated logs.")
    print("settings byte 19 maps to builder byte 8, where 3 became 5.")


with tempfile.TemporaryDirectory() as folder:
    base = Path(folder).resolve()
    base.chmod(0o700)
    if args.receive:
        review(base, args.receive, {"signer": args.signer, "head": args.head})
    else:
        bundle = args.send or base / "transfer"
        pins_out = export_builder(base, bundle)
        if args.send:
            print("signer=" + pins_out["signer"])
            print("head=" + pins_out["head"])
        else:
            review(base, bundle, pins_out)
