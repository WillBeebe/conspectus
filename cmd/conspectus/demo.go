package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	cs "github.com/WillBeebe/conspectus"
)

// Simulate the observations of two operators. Only the scoped workspace,
// signed journal and independently retained pins are needed at handoff.
func demo(ctx context.Context, out io.Writer) error {
	dir, err := os.MkdirTemp("", "conspectus-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	var prior *cs.History
	var pins []cs.Ack
	content := "retries=3\n"
	for i, agent := range []string{"builder", "reviewer"} {
		root := filepath.Join(dir, agent)
		if err := os.Mkdir(root, 0700); err != nil {
			return err
		}
		name := filepath.Join(root, "settings")
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			return err
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte("example grant for " + agent))
		b := cs.Binding{Session: fmt.Sprintf("demo-%d", i+1), Agent: agent, Grant: hex.EncodeToString(sum[:]), Scopes: []cs.Scope{{Kind: "file", Path: "settings", Access: "read_write"}}}
		f, err := stateFile(filepath.Join(dir, agent+".jsonl"), true)
		if err != nil {
			return err
		}
		defer f.Close()
		o, _, err := cs.Start(ctx, f, key, root, b, prior)
		if err != nil {
			return err
		}
		if i == 0 {
			content = "retries=5\n"
		} else {
			content = "# reviewed\n" + content
		}
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			return err
		}
		ack, err := o.Observe(ctx, "complete")
		if err != nil {
			return err
		}
		pins = append(pins, ack)
		h, err := (source{f.Name(), ack.Signer, ack.Head}).load()
		if err != nil {
			return err
		}
		if prior == nil {
			prior = h
			continue
		}
		if err := h.CheckParent(prior); err != nil {
			return err
		}
		if err := h.CheckWorkspace(ctx, root); err != nil {
			return err
		}
		trace, err := cs.Trace("settings", int64(len("# reviewed\nretries=")), h, prior)
		if err != nil {
			return err
		}
		if trace.Agent != "builder" || trace.Offset != 8 {
			return errors.New("unexpected attribution")
		}
		if err := os.WriteFile(name, []byte("retries=9\n"), 0600); err != nil {
			return err
		}
		if h.CheckWorkspace(ctx, root) == nil {
			return errors.New("unexpected substituted workspace")
		}
		return json.NewEncoder(out).Encode(map[string]any{"verified": pins, "trace": trace, "substitution_rejected": true})
	}
	return errors.New("missing handoff")
}
