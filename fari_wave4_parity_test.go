package conspectus

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/WillBeebe/conspectus/internal/faricli"
	"github.com/WillBeebe/conspectus/internal/farijournal"
)

type memJournalSink struct {
	bytes.Buffer
}

func (m *memJournalSink) Sync() error { return nil }

func refCanonicalHex(s string, n int) bool {
	if n <= 0 || len(s) != n*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func TestConspectusWave4FariBoundariesAndParity(t *testing.T) {
	ctx := context.Background()

	// 1. Path byte cap: 4096 bytes valid, 4097 bytes rejected.
	seg := strings.Repeat("a", 250)
	var b strings.Builder
	for b.Len()+len(seg)+1 <= MaxPathBytes {
		if b.Len() > 0 {
			b.WriteByte('/')
		}
		b.WriteString(seg)
	}
	if rem := MaxPathBytes - b.Len() - 1; rem > 0 {
		b.WriteByte('/')
		b.WriteString(strings.Repeat("b", rem))
	}
	exactMax := b.String()
	if len(exactMax) != MaxPathBytes || !ValidPath(exactMax) {
		t.Fatalf("expected 4096-byte segmented path to be valid (len=%d valid=%v)", len(exactMax), ValidPath(exactMax))
	}
	if ValidPath(exactMax + "x") {
		t.Fatal("4097-byte path should be rejected")
	}
	if _, err := farijournal.TryConspectusValidPath(exactMax + "x"); err == nil {
		t.Fatal("TryConspectusValidPath should return error on cap+1 (4097 bytes)")
	}

	// 2. Depth cap (64 vs 65) and Scope cap (1024 vs 1025).
	d64 := strings.Repeat("a/", 63) + "a"
	d65 := strings.Repeat("a/", 64) + "a"
	if !ValidPath(d64) || ValidPath(d65) {
		t.Fatalf("depth boundary mismatch: d64=%v d65=%v", ValidPath(d64), ValidPath(d65))
	}
	scopes1024 := make([]Scope, MaxScopes)
	for i := range scopes1024 {
		scopes1024[i] = Scope{Kind: "file", Path: fmt.Sprintf("f%04d.txt", i), Access: "read"}
	}
	if err := ValidateScopes(scopes1024); err != nil {
		t.Fatalf("1024 distinct scopes should pass: %v", err)
	}
	scopes1025 := append(scopes1024, Scope{Kind: "file", Path: "f1024.txt", Access: "read"})
	if err := ValidateScopes(scopes1025); err == nil {
		t.Fatal("1025 scopes (cap+1) should fail")
	}

	// 3. Diff on >64 KiB (140 KiB) files MUST produce minimal splice, NOT full replacement!
	oldBig := append(append(bytes.Repeat([]byte("A"), 70000), []byte("OLD")...), bytes.Repeat([]byte("Z"), 70000)...)
	newBig := append(append(bytes.Repeat([]byte("A"), 70000), []byte("NEW")...), bytes.Repeat([]byte("Z"), 70000)...)
	fOld := File{Path: "big.bin", Mode: 0o644, Size: int64(len(oldBig)), SHA256: fileDigest(oldBig)}
	fNew := File{Path: "big.bin", Mode: 0o644, Size: int64(len(newBig)), SHA256: fileDigest(newBig)}
	diffs := Diff(map[string][]byte{"big.bin": oldBig}, map[string][]byte{"big.bin": newBig}, []File{fOld}, []File{fNew})
	if len(diffs) != 1 || diffs[0].Offset != 70000 || diffs[0].Removed != 3 || diffs[0].Inserted != 3 {
		t.Fatalf("expected minimal splice on 140KB edit, got %+v", diffs)
	}
	// Straddle the 65536 chunk boundary directly.
	oldStraddle := append(bytes.Repeat([]byte("B"), 65535), []byte("XYZZY")...)
	newStraddle := append(bytes.Repeat([]byte("B"), 65535), []byte("X123Y")...)
	fSO := File{Path: "straddle.bin", Mode: 0o644, Size: int64(len(oldStraddle)), SHA256: fileDigest(oldStraddle)}
	fSN := File{Path: "straddle.bin", Mode: 0o644, Size: int64(len(newStraddle)), SHA256: fileDigest(newStraddle)}
	sDiffs := Diff(map[string][]byte{"straddle.bin": oldStraddle}, map[string][]byte{"straddle.bin": newStraddle}, []File{fSO}, []File{fSN})
	if len(sDiffs) != 1 || sDiffs[0].Offset != 65536 || sDiffs[0].Removed != 3 || sDiffs[0].Inserted != 3 {
		t.Fatalf("expected minimal splice across 64KiB chunk boundary, got %+v", sDiffs)
	}

	// 4. Observer.Observe on >32B event string MUST return error (zero panic!) and close observer.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	grant := strings.Repeat("a", 64)
	sink := &memJournalSink{}
	obs, _, err := Start(ctx, sink, key, root, Binding{
		Session: "s-evt", Agent: "builder", Grant: grant,
		Scopes: []Scope{{Kind: "file", Path: "a.txt", Access: "read_write"}},
	}, nil)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if _, err := obs.Observe(ctx, strings.Repeat("x", 64)); err == nil {
		t.Fatal("expected error on 64-byte event string")
	}
	// Verify signing key was zeroed immediately on Observe error (#185 #8).
	for i, b := range obs.key {
		if b != 0 {
			t.Fatalf("expected signing key byte %d to be zeroed after Observe error, got %d", i, b)
		}
	}
	if _, err := obs.Observe(ctx, "complete"); err == nil {
		t.Fatal("expected observer to remain permanently closed after invalid event")
	}
	// Verify diffWithErr returns error on over-cap path instead of silently skipping (#185 #7).
	if _, err := diffWithErr(nil, nil, nil, []File{{Path: strings.Repeat("a", MaxPathBytes+1), Mode: 0o644, Size: 1, SHA256: grant}}); err == nil {
		t.Fatal("expected diffWithErr to return error on >4096B path")
	}
	// Verify Seq<Utf8> item_size / item_size+1 validation in faricli (512 ok vs 513 err).
	if chk, err := faricli.TryConspectusCliCheckJsonKeyTokens([]string{strings.Repeat("k", 512)}, 1, false, true); err != nil || !chk.Ok {
		t.Fatalf("512B JSON key token should pass: %+v err=%v", chk, err)
	}
	if _, err := faricli.TryConspectusCliCheckJsonKeyTokens([]string{strings.Repeat("k", 513)}, 1, false, true); err == nil {
		t.Fatal("513B JSON key token (cap+1) should fail validation")
	}

	// 5. >1,024 files (1,100 files) through Start -> Observe -> Verify -> CheckWorkspace -> Trace!
	bigRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1100; i++ {
		p := filepath.Join(bigRoot, fmt.Sprintf("f%04d.txt", i))
		if err := os.WriteFile(p, []byte("init\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bigSink := &memJournalSink{}
	bigObs, _, err := Start(ctx, bigSink, key, bigRoot, Binding{
		Session: "s-1100", Agent: "builder", Grant: grant,
		Scopes: []Scope{{Kind: "directory", Path: ".", Access: "read_write"}},
	}, nil)
	if err != nil {
		t.Fatalf("Start with 1100 files failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bigRoot, "f1099.txt"), []byte("init\nTAIL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ack1100, err := bigObs.Observe(ctx, "complete")
	if err != nil {
		t.Fatalf("Observe(complete) with 1100 files failed: %v", err)
	}
	h1100, err := Verify(bytes.NewReader(bigSink.Bytes()), ack1100.Pin)
	if err != nil {
		t.Fatalf("Verify with 1100 files failed: %v", err)
	}
	if len(h1100.files) != 1100 {
		t.Fatalf("expected 1100 files in verified history, got %d", len(h1100.files))
	}
	if err := h1100.CheckWorkspace(ctx, bigRoot); err != nil {
		t.Fatalf("CheckWorkspace with 1100 files failed: %v", err)
	}
	attr1100, err := Trace("f1099.txt", 6, h1100)
	if err != nil || attr1100.Agent != "builder" || attr1100.Offset != 6 || attr1100.Change == nil {
		t.Fatalf("Trace on file #1099 failed: %+v err=%v", attr1100, err)
	}

	// Workspace limits cap (16384) vs cap+1 (16385).
	okLim, err := farijournal.TryConspectusCheckWorkspaceLimitsChunk(
		farijournal.WorkspaceLimAccF5{Ok: true, Count: 16383},
		[]farijournal.WorkspaceLimItemF5{{FileSize: 1, PathLen: 1}},
	)
	if err != nil || !okLim.Ok {
		t.Fatalf("cap 16384 should pass: %+v err=%v", okLim, err)
	}
	badLim, err := farijournal.TryConspectusCheckWorkspaceLimitsChunk(
		farijournal.WorkspaceLimAccF5{Ok: true, Count: 16384},
		[]farijournal.WorkspaceLimItemF5{{FileSize: 1, PathLen: 1}},
	)
	if err != nil || badLim.Ok {
		t.Fatalf("cap+1 (16385) should fail: %+v err=%v", badLim, err)
	}

	// 6. Trace across >32 handoff histories (35 chained histories!) — zero 32-history cap!
	chainRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(chainRoot, "log.txt")
	if err := os.WriteFile(targetFile, []byte("SEED\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var chain []*History
	var prevHist *History
	for i := 0; i < 35; i++ {
		s := &memJournalSink{}
		o, _, err := Start(ctx, s, key, chainRoot, Binding{
			Session: fmt.Sprintf("handoff-%02d", i),
			Agent:   fmt.Sprintf("agent-%02d", i),
			Grant:   grant,
			Scopes:  []Scope{{Kind: "file", Path: "log.txt", Access: "read_write"}},
		}, prevHist)
		if err != nil {
			t.Fatalf("handoff %d Start failed: %v", i, err)
		}
		curBytes, _ := os.ReadFile(targetFile)
		if err := os.WriteFile(targetFile, append([]byte("X"), curBytes...), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := o.Observe(ctx, "complete")
		if err != nil {
			t.Fatalf("handoff %d Observe failed: %v", i, err)
		}
		h, err := Verify(bytes.NewReader(s.Bytes()), a.Pin)
		if err != nil {
			t.Fatalf("handoff %d Verify failed: %v", i, err)
		}
		chain = append([]*History{h}, chain...) // newest first
		prevHist = h
	}
	// Each of the 35 histories prepended 1 byte "X", so "SEED\n" starts at offset 35.
	tr35, err := Trace("log.txt", 35, chain...)
	if err != nil || tr35.Agent != "agent-00" || tr35.Offset != 0 || tr35.Change != nil {
		t.Fatalf("Trace across 35 handoff histories failed: %+v err=%v", tr35, err)
	}

	// 7. Trace across >512 steps (550 checkpoints in one history!) — zero 512-step cap!
	stepRoot, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stepFile := filepath.Join(stepRoot, "s.txt")
	if err := os.WriteFile(stepFile, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	stepSink := &memJournalSink{}
	stepObs, _, err := Start(ctx, stepSink, key, stepRoot, Binding{
		Session: "s-550", Agent: "stepper", Grant: grant,
		Scopes: []Scope{{Kind: "file", Path: "s.txt", Access: "read_write"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cur := []byte("0")
	for i := 1; i <= 548; i++ {
		cur = append(cur, byte('a'+(i%26)))
		if err := os.WriteFile(stepFile, cur, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := stepObs.Observe(ctx, "checkpoint"); err != nil {
			t.Fatalf("checkpoint %d failed: %v", i, err)
		}
	}
	cur = append(cur, '!')
	if err := os.WriteFile(stepFile, cur, 0o600); err != nil {
		t.Fatal(err)
	}
	stepAck, err := stepObs.Observe(ctx, "complete")
	if err != nil {
		t.Fatal(err)
	}
	stepHist, err := Verify(bytes.NewReader(stepSink.Bytes()), stepAck.Pin)
	if err != nil {
		t.Fatalf("Verify 550-step history failed: %v", err)
	}
	// Byte at offset 520 was appended in checkpoint #520 (sequence 521).
	tr550, err := Trace("s.txt", 520, stepHist)
	if err != nil || tr550.Sequence != 521 || tr550.Change == nil {
		t.Fatalf("Trace across 550 steps failed: %+v err=%v", tr550, err)
	}

	// 8. Canonical wire JSON encoder bit-for-bit parity against encoding/json.Marshal.
	sampleRec := Record{
		Version: 1, Signer: strings.Repeat("a", 64), Sequence: 1, TimeNS: 123456789, Event: "activate",
		Binding: &Binding{
			Session: "s-1", Agent: "catēna/<a&b>", Run: "r1", Node: "n1", Task: "t1", Protocol: "p1",
			Generation: (1 << 63) + 7, Grant: strings.Repeat("b", 64), Reservation: "res", Fence: 42,
			Scopes: []Scope{{Kind: "file", Path: "catēna/\"q\"<x&y>.txt", Access: "read_write"}},
		},
		Parent: &Pin{Signer: strings.Repeat("c", 64), Head: strings.Repeat("d", 64)},
		Files:  []File{{Path: "catēna/\"q\"<x&y>.txt", Mode: 0o644, Size: 99, SHA256: strings.Repeat("e", 64)}},
		View:   strings.Repeat("f", 64),
	}
	gotRecJSON, err := encodeRecordJSON(sampleRec)
	if err != nil {
		t.Fatalf("encodeRecordJSON failed: %v", err)
	}
	wantRecJSON, _ := json.Marshal(sampleRec)
	if !bytes.Equal(gotRecJSON, wantRecJSON) {
		t.Fatalf("encodeRecordJSON mismatch:\n got: %s\nwant: %s", gotRecJSON, wantRecJSON)
	}
}

func FuzzConspectusFariParity(f *testing.F) {
	for _, s := range []string{
		"",
		".",
		"../bad",
		"catēna/<a&b>\"c\".txt",
		"line\u2028sep\u2029ok",
		strings.Repeat("a", 64),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) <= 128 && utf8.ValidString(s) {
			fHex, err := farijournal.TryConspectusCanonicalHex(s, 32)
			if err != nil {
				t.Fatalf("TryConspectusCanonicalHex err=%v", err)
			}
			if want := refCanonicalHex(s, 32); fHex != want {
				t.Fatalf("canonicalHex mismatch on %q: got %v want %v", s, fHex, want)
			}
		}
		if len(s) <= MaxPathBytes && utf8.ValidString(s) {
			fileObj := File{Path: s, Mode: 0o644, Size: 17, SHA256: strings.Repeat("a", 64)}
			gotJSON, err := farijournal.TryConspectusEncodeViewFileJson(toF5File(fileObj))
			if err != nil {
				t.Fatalf("TryConspectusEncodeViewFileJson err=%v", err)
			}
			wantJSON, _ := json.Marshal(fileObj)
			if gotJSON != string(wantJSON) {
				t.Fatalf("ViewFile JSON mismatch on %q:\n got: %s\nwant: %s", s, gotJSON, wantJSON)
			}
		}
	})
}
