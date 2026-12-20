package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/conspectus/examples/handoff/internal/policy"
)

func TestParseConfigModes(t *testing.T) {
	var errBuf bytes.Buffer

	cfg, mode, err := parseConfig([]string{"/tmp/conspectus"}, &errBuf)
	if err != nil || mode != policy.ModeVerdictRunFull || cfg.cli != "/tmp/conspectus" {
		t.Fatalf("unexpected default mode: cfg=%+v mode=%v err=%v", cfg, mode, err)
	}

	cfg, mode, err = parseConfig([]string{"/tmp/conspectus", "--send", "/tmp/tx"}, &errBuf)
	if err != nil || mode != policy.ModeVerdictSendOnly || cfg.cli != "/tmp/conspectus" || cfg.send != "/tmp/tx" {
		t.Fatalf("unexpected send mode: cfg=%+v mode=%v err=%v", cfg, mode, err)
	}

	cfg, mode, err = parseConfig([]string{"/tmp/conspectus", "--receive", "/tmp/tx", "--signer", "aa", "--head", "bb"}, &errBuf)
	if err != nil || mode != policy.ModeVerdictReceiveOnly || cfg.receive != "/tmp/tx" || cfg.signer != "aa" || cfg.head != "bb" {
		t.Fatalf("unexpected receive mode: cfg=%+v mode=%v err=%v", cfg, mode, err)
	}

	for _, bad := range [][]string{
		{"--send", "a", "--receive", "b", "--signer", "s", "--head", "h"},
		{"--receive", "b"},
		{"--receive", "b", "--signer", "s"},
		{"--signer", "s"},
		{"--send", "a", "--head", "h"},
	} {
		if _, _, err := parseConfig(bad, &errBuf); err == nil {
			t.Errorf("expected error for invalid args %v", bad)
		}
	}
}

func TestEndToEndHandoffWithConspectusBinary(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "conspectus")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/conspectus")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build conspectus: %v\n%s", err, out)
	}

	// 1. Full single-command demo
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{binPath}, &out, &errBuf); code != 0 {
		t.Fatalf("default runCLI failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "settings byte 19 maps to builder byte 8, where 3 became 5.") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// 2. Separate --send and --receive
	txDir := filepath.Join(tmp, "transfer")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{binPath, "--send", txDir}, &out, &errBuf); code != 0 {
		t.Fatalf("--send failed (code=%d): %s", code, errBuf.String())
	}
	var signer, head string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if v, ok := strings.CutPrefix(line, "signer="); ok {
			signer = v
		} else if v, ok := strings.CutPrefix(line, "head="); ok {
			head = v
		}
	}
	if signer == "" || head == "" {
		t.Fatalf("missing pins in --send output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{binPath, "--receive", txDir, "--signer", signer, "--head", head}, &out, &errBuf); code != 0 {
		t.Fatalf("--receive failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Verified both sessions.") {
		t.Fatalf("unexpected --receive stdout: %q", out.String())
	}

	// 3. Tampered head pin must fail closed
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{binPath, "--receive", txDir, "--signer", signer, "--head", strings.Repeat("0", 64)}, &out, &errBuf); code == 0 {
		t.Fatalf("expected --receive with stale head pin to fail")
	}
}
