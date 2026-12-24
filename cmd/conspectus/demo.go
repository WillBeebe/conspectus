package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	cs "github.com/WillBeebe/conspectus"
	"github.com/WillBeebe/conspectus/internal/faricli"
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
	for i := 0; i < 2; i++ {
		plan, perr := faricli.TryConspectusDemoStepPlan(int64(i))
		if perr != nil {
			return perr
		}
		root := filepath.Join(dir, plan.Agent)
		if err := os.Mkdir(root, 0700); err != nil {
			return err
		}
		name := filepath.Join(root, plan.ScopePath)
		if err := os.WriteFile(name, []byte(plan.InitialContent), 0600); err != nil {
			return err
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte("example grant for " + plan.Agent))
		b := cs.Binding{Session: plan.Session, Agent: plan.Agent, Grant: hex.EncodeToString(sum[:]), Scopes: []cs.Scope{{Kind: plan.ScopeKind, Path: plan.ScopePath, Access: plan.ScopeAccess}}}
		f, err := stateFile(filepath.Join(dir, plan.Agent+".jsonl"), true)
		if err != nil {
			return err
		}
		defer f.Close()
		o, _, err := cs.Start(ctx, f, key, root, b, prior)
		if err != nil {
			return err
		}
		if err := os.WriteFile(name, []byte(plan.UpdatedContent), 0600); err != nil {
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
		trace, err := cs.Trace(plan.ScopePath, int64(len("# reviewed\nretries=")), h, prior)
		if err != nil {
			return err
		}
		if chk, cerr := faricli.TryConspectusDemoCheckTrace(trace.Agent, trace.Offset, plan.ExpectedTraceAgent, plan.ExpectedTraceOffset); cerr != nil {
			return cerr
		} else if !chk.Ok {
			return errors.New(chk.ErrorMsg)
		}
		if err := os.WriteFile(name, []byte(plan.TamperContent), 0600); err != nil {
			return err
		}
		if chk, cerr := faricli.TryConspectusDemoTamperRejected(h.CheckWorkspace(ctx, root) == nil); cerr != nil {
			return cerr
		} else if !chk.Ok {
			return errors.New(chk.ErrorMsg)
		}
		return json.NewEncoder(out).Encode(map[string]any{"verified": pins, "trace": trace, "substitution_rejected": true})
	}
	return errors.New("missing handoff")
}
