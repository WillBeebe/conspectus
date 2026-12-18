//go:build linux || darwin

package conspectus

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sink struct {
	bytes.Buffer
	fail bool
}

func (s *sink) Sync() error {
	if s.fail {
		return errors.New("storage unavailable")
	}
	return nil
}

func binding(id string) Binding {
	return Binding{Session: id, Agent: "agent-" + id, Grant: strings.Repeat("a", 64), Scopes: []Scope{{Kind: "file", Path: "data", Access: "read_write"}}}
}
func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func content(t *testing.T, root, s string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "data"), []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}
func openLog(t *testing.T, s *sink, ack Ack) *History {
	t.Helper()
	h, err := Verify(bytes.NewReader(s.Bytes()), ack.Pin)
	if err != nil || h.Ack() != ack {
		t.Fatalf("verify: %v", err)
	}
	return h
}

func TestHandoffAndTrace(t *testing.T) {
	ctx := t.Context()
	root := captureTemp(t)
	content(t, root, "basic")
	first := &sink{}
	b := binding("first")
	o, start, err := Start(ctx, first, newKey(t), root, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	b.Scopes[0].Access = "read"
	content(t, root, "baXsic")
	mid, err := o.Observe(ctx, "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	content(t, root, "baX")
	end, err := o.Observe(ctx, "complete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Observe(ctx, "checkpoint"); err == nil {
		t.Fatal("reopened closed session")
	}
	h := openLog(t, first, end)
	second := &sink{}
	next := binding("second")
	content(t, root, "new")
	if _, _, err := Start(ctx, second, newKey(t), root, next, h); err == nil || second.Len() != 0 {
		t.Fatal("stale handoff signed")
	}
	content(t, root, "baX")
	p, _, err := Start(ctx, second, newKey(t), root, next, h)
	if err != nil {
		t.Fatal(err)
	}
	content(t, root, "ABbaX")
	closed, err := p.Observe(ctx, "complete")
	if err != nil {
		t.Fatal(err)
	}
	h2 := openLog(t, second, closed)
	for _, tc := range []struct {
		offset, origin int64
		ack            Ack
	}{{0, 0, closed}, {2, 0, start}, {4, 2, mid}} {
		res, err := Trace("data", tc.offset, h2, h)
		if err != nil || res.Offset != tc.origin || res.Ack != tc.ack {
			t.Fatalf("%+v: %+v %v", tc, res, err)
		}
	}
	if _, err := Trace("data", 4, h2, h2); err == nil {
		t.Fatal("accepted wrong predecessor")
	}
	if _, err := Trace("data", 5, h2); err == nil {
		t.Fatal("accepted EOF")
	}
	if err := h2.CheckWorkspace(ctx, root); err != nil {
		t.Fatal(err)
	}
	content(t, root, "other")
	if err := h2.CheckWorkspace(ctx, root); err == nil {
		t.Fatal("workspace substitution")
	}
}

func TestJournalTamperingAndRollback(t *testing.T) {
	ctx := t.Context()
	root := captureTemp(t)
	log := &sink{}
	key := newKey(t)
	o, start, err := Start(ctx, log, key, root, binding("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.Clone(log.Bytes())
	content(t, root, "one")
	if _, err := o.Observe(ctx, "checkpoint"); err != nil {
		t.Fatal(err)
	}
	content(t, root, "two")
	end, err := o.Observe(ctx, "complete")
	if err != nil {
		t.Fatal(err)
	}
	openLog(t, log, end)
	lines := bytes.Split(log.Bytes(), []byte{'\n'})
	if _, err := Verify(bytes.NewReader(prefix), start.Pin); err == nil {
		t.Fatal("trusted open prefix")
	}
	for name, raw := range map[string][]byte{
		"prefix":  prefix,
		"cut":     log.Bytes()[:log.Len()-1],
		"drop":    bytes.Join([][]byte{lines[0], lines[2], nil}, []byte{'\n'}),
		"reorder": bytes.Join([][]byte{lines[0], lines[2], lines[1], nil}, []byte{'\n'}),
		"grant":   bytes.Replace(log.Bytes(), []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("b", 64)), 1),
		"append":  append(bytes.Clone(log.Bytes()), prefix...),
		"unknown": bytes.Replace(log.Bytes(), []byte(`{"record":`), []byte(`{"extra":1,"record":`), 1),
	} {
		if _, err := Verify(bytes.NewReader(raw), end.Pin); err == nil {
			t.Fatal("accepted " + name)
		}
	}
	// Even a valid signature over a semantically impossible replacement
	// must fail verification when the signer supplies a fresh terminal pin.
	for _, mutate := range []func(*Record){
		func(r *Record) { r.Changes[0].Offset = 42 },
		func(r *Record) { r.Changes[0].Before.Size = 0 },
		func(r *Record) { r.Previous = start.Head },
		func(r *Record) { r.Event = "activate" },
		func(r *Record) { r.View = strings.Repeat("0", 64) },
	} {
		var env envelope
		if err := json.Unmarshal(lines[2], &env); err != nil {
			t.Fatal(err)
		}
		mutate(&env.Record)
		b, _ := json.Marshal(env.Record)
		env.Signature = hex.EncodeToString(ed25519.Sign(key, append([]byte(signDomain), b...)))
		line, _ := json.Marshal(env)
		raw := bytes.Join([][]byte{lines[0], lines[1], line, nil}, []byte{'\n'})
		pin := Pin{end.Signer, digest(headDomain, line)}
		if _, err := Verify(bytes.NewReader(raw), pin); err == nil {
			t.Fatal("accepted inconsistent signed record")
		}
	}
}

func TestFailedSessionsAndStorage(t *testing.T) {
	ctx := t.Context()
	root := captureTemp(t)
	key := newKey(t)
	bad := bytes.Clone(key)
	bad[63] ^= 1
	if _, _, err := Start(ctx, &sink{}, bad, root, binding("bad"), nil); err == nil {
		t.Fatal("accepted inconsistent key")
	}
	for _, event := range []string{"failed", "cancelled"} {
		log := &sink{}
		o, _, err := Start(ctx, log, key, root, binding("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := o.Observe(ctx, event)
		if err != nil {
			t.Fatal(err)
		}
		parent := openLog(t, log, ack)
		if _, _, err := Start(ctx, &sink{}, key, root, binding("y"), parent); err == nil {
			t.Fatal("unsuccessful parent")
		}
	}
	log := &sink{}
	o, _, err := Start(ctx, log, key, root, binding("disk"), nil)
	if err != nil {
		t.Fatal(err)
	}
	log.fail = true
	if ack, err := o.Observe(ctx, "complete"); err == nil || ack.Head != "" {
		t.Fatal("acknowledged failed sync")
	}
	log.fail = false
	if _, err := o.Observe(ctx, "complete"); err == nil {
		t.Fatal("resumed uncertain log")
	}
}

func TestFinalSlotAndEmptyDigest(t *testing.T) {
	if validFile(File{Path: "empty", SHA256: strings.Repeat("0", 64)}) || !validFile(File{Path: "empty", SHA256: fileDigest(nil)}) {
		t.Fatal("invalid empty file handling")
	}
	h := &History{steps: make([]step, MaxRecords-1)}
	h.ack.Signer = strings.Repeat("0", 64)
	r := Record{Signer: h.ack.Signer, TimeNS: 1, Version: 1, Sequence: MaxRecords, Event: "checkpoint"}
	if err := h.advance(r); err == nil {
		t.Fatal("accepted checkpoint with no remaining terminal slot")
	}
	r.Event = "complete"
	if err := h.advance(r); err != nil {
		t.Fatal(err)
	}
}
