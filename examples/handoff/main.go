// Command handoff runs two independent Conspectus observer processes with
// fresh keys and separate workspaces to verify a builder-to-reviewer handoff.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/conspectus/examples/handoff/internal/policy"
)

const commandTimeout = 15 * time.Second

type ack struct {
	Event  string `json:"event"`
	Signer string `json:"signer"`
	Head   string `json:"head"`
}

type traceResult struct {
	Agent  string `json:"agent"`
	Offset int64  `json:"offset"`
	Head   string `json:"head"`
}

type scopeSpec struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Access string `json:"access"`
}

type activateMsg struct {
	Session string      `json:"session"`
	Agent   string      `json:"agent"`
	Grant   string      `json:"grant"`
	Scopes  []scopeSpec `json:"scopes"`
}

type config struct {
	cli     string
	send    string
	receive string
	signer  string
	head    string
}

func exampleGrant(name string) string {
	// In Nectere the worker lease supplies this digest.
	sum := sha256.Sum256([]byte("example " + name))
	return hex.EncodeToString(sum[:])
}

func normalizeArgs(args []string) ([]string, string, error) {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if name == "send" || name == "receive" || name == "signer" || name == "head" {
				if i+1 >= len(args) {
					return nil, "", fmt.Errorf("flag needs an argument: %s", a)
				}
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) > 1 {
		return nil, "", fmt.Errorf("unexpected positional arguments: %v", pos[1:])
	}
	cli := "conspectus"
	if len(pos) == 1 && pos[0] != "" {
		cli = pos[0]
	}
	return flags, cli, nil
}

func parseConfig(args []string, stderr io.Writer) (config, policy.ModeVerdict, error) {
	flagArgs, cli, err := normalizeArgs(args)
	if err != nil {
		return config{}, 0, err
	}
	fs := flag.NewFlagSet("handoff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg config
	cfg.cli = cli
	fs.StringVar(&cfg.send, "send", "", "export a synthetic handoff to a new directory")
	fs.StringVar(&cfg.receive, "receive", "", "import the synthetic handoff")
	fs.StringVar(&cfg.signer, "signer", "", "expected builder public signer")
	fs.StringVar(&cfg.head, "head", "", "expected builder terminal head")
	if err := fs.Parse(flagArgs); err != nil {
		return config{}, 0, err
	}

	verdict, err := policy.CheckCliMode(cfg.send != "", cfg.receive != "", cfg.signer != "", cfg.head != "")
	if err != nil {
		return config{}, 0, err
	}
	switch verdict {
	case policy.ModeVerdictConflictingModes:
		return config{}, verdict, errors.New("--send and --receive are mutually exclusive")
	case policy.ModeVerdictMissingPins:
		return config{}, verdict, errors.New("--receive needs both --signer and --head")
	case policy.ModeVerdictUnexpectedPins:
		return config{}, verdict, errors.New("pins require --receive")
	}
	return cfg, verdict, nil
}

func invoke(cli string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", cli, args[0], err, msg)
		}
		return nil, fmt.Errorf("%s %s: %w", cli, args[0], err)
	}
	return stdout.Bytes(), nil
}

func invokeReject(cli string, args ...string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...)
	err := cmd.Run()
	if err == nil {
		return false, errors.New("accepted substituted evidence")
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return true, nil
}

func pinArgs(journal string, pin ack, parent bool) []string {
	prefix := "--"
	if parent {
		prefix = "--parent-"
	}
	return []string{prefix + "journal", journal, prefix + "signer", pin.Signer, prefix + "head", pin.Head}
}

func sendEvent(stdin io.Writer, stdout *bufio.Reader, msg any) (ack, error) {
	raw, err := json.Marshal(msg)
	if err != nil {
		return ack{}, err
	}
	raw = append(raw, '\n')
	if _, err := stdin.Write(raw); err != nil {
		return ack{}, err
	}
	line, err := stdout.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return ack{}, err
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return ack{}, errors.New("observer exited without an acknowledgement")
	}
	var out ack
	if err := json.Unmarshal(line, &out); err != nil {
		return ack{}, err
	}
	return out, nil
}

type runStats struct {
	journal             string
	final               ack
	rejectedWrongGrant  bool
	rejectedInitialHead bool
	rejectedTruncated   bool
}

func runSession(cli, base, name string, before, after []byte, parent ...string) (runStats, error) {
	root := filepath.Join(base, name)
	if err := os.Mkdir(root, 0700); err != nil {
		return runStats{}, err
	}
	target := filepath.Join(root, "settings")
	if err := os.WriteFile(target, before, 0600); err != nil {
		return runStats{}, err
	}
	if err := os.Chmod(target, 0600); err != nil {
		return runStats{}, err
	}

	key := filepath.Join(base, name+".key")
	journal := filepath.Join(base, name+".jsonl")
	keyOut, err := invoke(cli, "keygen", "--key", key)
	if err != nil {
		return runStats{}, err
	}
	var keyRes struct {
		Signer string `json:"signer"`
	}
	if err := json.Unmarshal(keyOut, &keyRes); err != nil {
		return runStats{}, err
	}
	grant := exampleGrant(name)

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	obsArgs := append([]string{"observe", "--key", key, "--journal", journal, "--root", root}, parent...)
	cmd := exec.CommandContext(ctx, cli, obsArgs...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return runStats{}, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return runStats{}, err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		return runStats{}, err
	}

	reader := bufio.NewReader(stdoutPipe)
	initial, err := sendEvent(stdin, reader, activateMsg{
		Session: "run-" + name,
		Agent:   name,
		Grant:   grant,
		Scopes:  []scopeSpec{{Path: "settings", Kind: "file", Access: "read_write"}},
	})
	if err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return runStats{}, err
	}
	okInit, err := policy.ValidAck(initial.Signer == keyRes.Signer, initial.Event == "activate")
	if err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return runStats{}, err
	}
	if !okInit {
		_ = stdin.Close()
		_ = cmd.Wait()
		return runStats{}, errors.New("unexpected signer or activation")
	}

	if err := os.WriteFile(target, after, 0600); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return runStats{}, err
	}
	final, err := sendEvent(stdin, reader, map[string]string{"event": "complete"})
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if err != nil {
		return runStats{}, err
	}
	okFinal, err := policy.ValidAck(final.Signer == keyRes.Signer, final.Event == "complete")
	if err != nil {
		return runStats{}, err
	}
	if waitErr != nil || !okFinal {
		return runStats{}, fmt.Errorf("unconfirmed observation: %v (%s)", waitErr, strings.TrimSpace(stderrBuf.String()))
	}

	verifyBase := append([]string{"verify"}, pinArgs(journal, final, false)...)
	verifyBase = append(verifyBase, parent...)
	if _, err := invoke(cli, append(append([]string{}, verifyBase...), "--grant", grant, "--root", root)...); err != nil {
		return runStats{}, err
	}
	badGrant := strings.Repeat("f", 64)
	rejectedWrongGrant, err := invokeReject(cli, append(append([]string{}, verifyBase...), "--grant", badGrant)...)
	if err != nil {
		return runStats{}, err
	}
	rejectedInitialHead, err := invokeReject(cli, append([]string{"verify"}, pinArgs(journal, initial, false)...)...)
	if err != nil {
		return runStats{}, err
	}

	journalBytes, err := os.ReadFile(journal)
	if err != nil {
		return runStats{}, err
	}
	nl := bytes.IndexByte(journalBytes, '\n')
	if nl < 0 {
		return runStats{}, errors.New("expected multi-line journal")
	}
	partial := filepath.Join(base, name+"-partial.jsonl")
	if err := os.WriteFile(partial, journalBytes[:nl+1], 0600); err != nil {
		return runStats{}, err
	}
	rejectedTruncated, err := invokeReject(cli, append([]string{"verify"}, pinArgs(partial, final, false)...)...)
	if err != nil {
		return runStats{}, err
	}

	return runStats{
		journal:             journal,
		final:               final,
		rejectedWrongGrant:  rejectedWrongGrant,
		rejectedInitialHead: rejectedInitialHead,
		rejectedTruncated:   rejectedTruncated,
	}, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

func exportBuilder(cli, base, dest string) (runStats, error) {
	stats, err := runSession(cli, base, "builder", []byte("retries=3\n"), []byte("retries=5\n"))
	if err != nil {
		return runStats{}, err
	}
	if err := os.MkdirAll(dest, 0700); err != nil {
		return runStats{}, err
	}
	if err := os.Chmod(dest, 0700); err != nil {
		return runStats{}, err
	}
	// Export only the public example file and journal. Never copy the key.
	if err := copyFile(stats.journal, filepath.Join(dest, "builder.jsonl"), 0600); err != nil {
		return runStats{}, err
	}
	if err := copyFile(filepath.Join(base, "builder", "settings"), filepath.Join(dest, "settings"), 0600); err != nil {
		return runStats{}, err
	}
	return stats, nil
}

func review(cli, base, source string, builder ack, builderRejections [3]bool, out io.Writer) error {
	received := filepath.Join(source, "builder.jsonl")
	grant := exampleGrant("builder")
	verifyArgs := append([]string{"verify"}, pinArgs(received, builder, false)...)
	verifyArgs = append(verifyArgs, "--grant", grant)
	checkedRaw, err := invoke(cli, verifyArgs...)
	if err != nil {
		return err
	}
	var checked ack
	if err := json.Unmarshal(checkedRaw, &checked); err != nil {
		return err
	}
	if checked.Event != "complete" {
		return errors.New("incomplete handoff")
	}

	edited, err := os.ReadFile(filepath.Join(source, "settings"))
	if err != nil {
		return err
	}
	parent := pinArgs(received, builder, true)
	after := append([]byte("# reviewed\n"), edited...)
	revStats, err := runSession(cli, base, "reviewer", edited, after, parent...)
	if err != nil {
		return err
	}
	if revStats.final.Signer == builder.Signer {
		return errors.New("expected distinct signers")
	}

	traceArgs := append([]string{"trace"}, pinArgs(revStats.journal, revStats.final, false)...)
	traceArgs = append(traceArgs, parent...)
	traceArgs = append(traceArgs, "--path", "settings", "--offset", "19")
	traceRaw, err := invoke(cli, traceArgs...)
	if err != nil {
		return err
	}
	var trace traceResult
	if err := json.Unmarshal(traceRaw, &trace); err != nil {
		return err
	}

	verified, err := policy.HandoffVerified(
		revStats.final.Signer != builder.Signer,
		trace.Agent == "builder",
		trace.Offset == 8,
		trace.Head == builder.Head,
		revStats.rejectedWrongGrant && builderRejections[0],
		revStats.rejectedInitialHead && builderRejections[1],
		revStats.rejectedTruncated && builderRejections[2],
	)
	if err != nil {
		return err
	}
	if !verified {
		return errors.New("incorrect origin or tamper check")
	}
	fmt.Fprintln(out, "Verified both sessions. Rejected wrong grants, stale heads and truncated logs.")
	fmt.Fprintln(out, "settings byte 19 maps to builder byte 8, where 3 became 5.")
	return nil
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	cfg, mode, err := parseConfig(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "handoff: %v\n", err)
		return 2
	}

	tmpDir, err := os.MkdirTemp("", "conspectus-handoff-*")
	if err != nil {
		fmt.Fprintf(stderr, "handoff: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)
	base, err := filepath.EvalSymlinks(tmpDir)
	if err != nil {
		base = tmpDir
	}
	if err := os.Chmod(base, 0700); err != nil {
		fmt.Fprintf(stderr, "handoff: %v\n", err)
		return 1
	}

	switch mode {
	case policy.ModeVerdictSendOnly:
		stats, err := exportBuilder(cfg.cli, base, cfg.send)
		if err != nil {
			fmt.Fprintf(stderr, "handoff: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "signer=%s\nhead=%s\n", stats.final.Signer, stats.final.Head)
		return 0
	case policy.ModeVerdictReceiveOnly:
		err := review(cfg.cli, base, cfg.receive, ack{Signer: cfg.signer, Head: cfg.head}, [3]bool{true, true, true}, stdout)
		if err != nil {
			fmt.Fprintf(stderr, "handoff: %v\n", err)
			return 1
		}
		return 0
	default:
		bundle := filepath.Join(base, "transfer")
		stats, err := exportBuilder(cfg.cli, base, bundle)
		if err != nil {
			fmt.Fprintf(stderr, "handoff: %v\n", err)
			return 1
		}
		rejections := [3]bool{stats.rejectedWrongGrant, stats.rejectedInitialHead, stats.rejectedTruncated}
		if err := review(cfg.cli, base, bundle, stats.final, rejections, stdout); err != nil {
			fmt.Fprintf(stderr, "handoff: %v\n", err)
			return 1
		}
		return 0
	}
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}
