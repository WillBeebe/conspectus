//go:build linux || darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/conspectus"
	"golang.org/x/sys/unix"
)

// Exercise the binary and its streaming protocol across a real process
// boundary. Each response must be readable while stdin is still open.
func TestObserveProtocol(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "conspectus")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}
	secure := filepath.Join(base, "secure")
	root := filepath.Join(base, "workspace")
	for _, dir := range []string{secure, root} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(secure, "private")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	keyOut, err := exec.CommandContext(ctx, bin, "keygen", "--key", key).Output()
	var generated struct {
		Signer string `json:"signer"`
	}
	if err != nil || json.Unmarshal(keyOut, &generated) != nil || len(generated.Signer) != 64 {
		t.Fatalf("keygen: %v", err)
	}
	priv, err := os.ReadFile(key)
	if err != nil || len(priv) == 0 {
		t.Fatalf("missing generated test key: %v", err)
	}
	const before = "private file content marker"
	const after = "private file changed marker"
	const other = "ungranted-name"
	write := func(t *testing.T, name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, other, "private sibling contents")
	checkPrivate := func(t *testing.T, data []byte) {
		t.Helper()
		for _, secret := range []string{before, after, other, root, key, string(bytes.TrimSpace(priv))} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("private bytes or host paths escaped into CLI output")
			}
		}
	}
	checkPrivate(t, keyOut)
	activate := func(path, access string) string {
		return `{"session":"job-1","agent":"worker-1","grant":"` + strings.Repeat("a", 64) + `","scopes":[{"kind":"file","path":"` + path + `","access":"` + access + `"}]}`
	}
	command := func(log string) *exec.Cmd {
		return exec.CommandContext(ctx, bin, "observe", "--key", key, "--journal", log, "--root", root)
	}
	verify := func(t *testing.T, log string, pin conspectus.Ack, wantOK bool) {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, "verify", "--journal", log, "--signer", pin.Signer, "--head", pin.Head)
		out, err := cmd.CombinedOutput()
		checkPrivate(t, out)
		if (err == nil) != wantOK || ctx.Err() != nil {
			t.Fatalf("verify: %v, want success=%v", err, wantOK)
		}
		if wantOK {
			var got conspectus.Ack
			if json.Unmarshal(out, &got) != nil || got != pin {
				t.Fatal("verified receipt differs from terminal response")
			}
		}
	}

	t.Run("checkpoint and terminal pins", func(t *testing.T) {
		write(t, "input", before)
		log := filepath.Join(secure, "ok.jsonl")
		p := startObserver(t, command(log))
		first := p.step(t, activate("input", "read_write"), 1, "activate")
		if first.Signer != generated.Signer {
			t.Fatal("unexpected signing key")
		}
		write(t, "input", after)
		middle := p.step(t, `{"event":"checkpoint"}`, 2, "checkpoint")
		last := p.step(t, `{"event":"complete"}`, 3, "complete")
		if err := p.cmd.Wait(); err != nil {
			t.Fatalf("observe: %v", err)
		}
		if first.Head == middle.Head || last.Head == middle.Head {
			t.Fatal("unchanged head")
		}
		data, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		checkPrivate(t, data)
		checkPrivate(t, p.stderr.Bytes())
		h, err := conspectus.Verify(bytes.NewReader(data), last.Pin)
		if err != nil || h.Binding().Grant != strings.Repeat("a", 64) {
			t.Fatalf("offline verification: %v", err)
		}
		found, err := conspectus.Trace("input", int64(len("private file c")), h)
		if err != nil || found.Ack != middle || found.Change == nil || found.Change.Offset != int64(len("private file c")) {
			t.Fatalf("changed byte was not attributed to the checkpoint: %v", err)
		}
		verify(t, log, last, true)
		link := filepath.Join(secure, "link")
		if err := os.Symlink(log, link); err != nil {
			t.Fatal(err)
		}
		verify(t, link, last, false)
		pipe := filepath.Join(secure, "pipe")
		if err := unix.Mkfifo(pipe, 0600); err != nil {
			t.Fatal(err)
		}
		limited, stop := context.WithTimeout(t.Context(), 3*time.Second)
		defer stop()
		err = exec.CommandContext(limited, bin, "verify", "--journal", pipe, "--signer", last.Signer, "--head", last.Head).Run()
		if err == nil || limited.Err() != nil {
			t.Fatalf("FIFO must fail immediately: %v", err)
		}
		verify(t, log, middle, false)
		last.Signer = strings.Repeat("0", 64)
		verify(t, log, last, false)
	})

	t.Run("read-only mutation", func(t *testing.T) {
		write(t, "input", before)
		log := filepath.Join(secure, "read.jsonl")
		p := startObserver(t, command(log))
		first := p.step(t, activate("input", "read"), 1, "activate")
		write(t, "input", after)
		if _, err := io.WriteString(p.stdin, "{\"event\":\"complete\"}\n"); err != nil {
			t.Fatal(err)
		}
		p.stdin.Close()
		if err := p.cmd.Wait(); err == nil || ctx.Err() != nil {
			t.Fatalf("read-only mutation: %v", err)
		}
		checkPrivate(t, p.stderr.Bytes())
		verify(t, log, first, false)
	})

	t.Run("crash leaves incomplete prefix", func(t *testing.T) {
		log := filepath.Join(secure, "interrupted.jsonl")
		p := startObserver(t, command(log))
		first := p.step(t, activate("input", "read"), 1, "activate")
		if err := p.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = p.cmd.Wait()
		if st, err := os.Stat(log); err != nil || st.Size() == 0 {
			t.Fatal("missing acknowledged prefix")
		}
		verify(t, log, first, false)
	})

	t.Run("reject aliases and malformed input", func(t *testing.T) {
		rootLink := filepath.Join(base, "workspace-link")
		if err := os.Symlink(root, rootLink); err != nil {
			t.Fatal(err)
		}
		activation := activate("input", "read")
		for _, tc := range []struct{ root, log, request string }{
			{rootLink, filepath.Join(secure, "linked-root.jsonl"), activation},
			{root, filepath.Join(base, "WORKSPACE", "journal.jsonl"), activation},
			{root, filepath.Join(secure, "bad-encoding.jsonl"), activate("in\xffput", "read")},
			{root, filepath.Join(secure, "aliased-field.jsonl"), strings.Replace(activation, "scopes", "ſcopes", 1)},
			{root, filepath.Join(secure, "duplicate-field.jsonl"), strings.Replace(activation, `"scopes"`, `"scopes":[],"scopes"`, 1)},
		} {
			p := exec.CommandContext(ctx, bin, "observe", "--key", key, "--root", tc.root, "--journal", tc.log)
			p.Stdin = strings.NewReader(tc.request + "\n{\"event\":\"complete\"}\n")
			out, err := p.CombinedOutput()
			if err == nil || ctx.Err() != nil || bytes.Contains(out, []byte(`"event":"activate"`)) {
				t.Fatalf("invalid case %s accepted: %v", filepath.Base(tc.log), err)
			}
			if _, err := os.Stat(tc.log); !os.IsNotExist(err) {
				t.Fatalf("unexpected journal for invalid case %s", filepath.Base(tc.log))
			}
		}
	})
	t.Run("invalid grants and key permissions", func(t *testing.T) {
		for _, tc := range []struct {
			path, log string
			loose     bool
		}{
			{"../secure/private", "escape.jsonl", false},
			{"input", "permissions.jsonl", true},
		} {
			if tc.loose {
				if err := os.Chmod(key, 0644); err != nil {
					t.Fatal(err)
				}
			}
			p := command(filepath.Join(secure, tc.log))
			p.Stdin = strings.NewReader(activate(tc.path, "read") + "\n{\"event\":\"complete\"}\n")
			out, err := p.CombinedOutput()
			checkPrivate(t, out)
			if err == nil || ctx.Err() != nil || bytes.Contains(out, []byte(`"event":"activate"`)) {
				t.Fatalf("invalid case %s accepted, error %v", tc.log, err)
			}
		}
	})
}

type observerProcess struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr bytes.Buffer
}

func startObserver(t *testing.T, cmd *exec.Cmd) *observerProcess {
	t.Helper()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := &observerProcess{cmd: cmd, stdin: in, stdout: bufio.NewReader(out)}
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return p
}

func (p *observerProcess) step(t *testing.T, line string, seq int, event string) conspectus.Ack {
	t.Helper()
	if _, err := io.WriteString(p.stdin, line+"\n"); err != nil {
		t.Fatal(err)
	}
	out, err := p.stdout.ReadBytes('\n')
	if err != nil {
		t.Fatalf("response %d: %v", seq, err)
	}
	var ack conspectus.Ack
	if json.Unmarshal(out, &ack) != nil || ack.Sequence != seq || ack.Event != event || len(ack.Head) != 64 || len(ack.Signer) != 64 {
		t.Fatalf("invalid receipt for %s", event)
	}
	if _, err := hex.DecodeString(ack.Head); err != nil {
		t.Fatal(err)
	}
	return ack
}
