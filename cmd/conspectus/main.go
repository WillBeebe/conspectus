// Command conspectus is an operator-side observer and offline verifier.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	cs "github.com/WillBeebe/conspectus"
	"golang.org/x/sys/unix"
)

const usage = `conspectus — experimental scoped workspace observations
  keygen  --key FILE
  observe --key FILE --journal NEW --root DIR [parent flags]
  verify  --journal FILE --signer HEX --head HEX [--grant HEX] [--root DIR] [parent flags]
  trace   --journal FILE --signer HEX --head HEX --path FILE --offset N [parent flags]
  demo
Parent flags: --parent-journal FILE --parent-signer HEX --parent-head HEX
Observe reads a binding, then checkpoint or terminal events, one JSON object per line.
Keep keys and new journals in owner-only directories outside the workspace.`

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "conspectus:", err)
		os.Exit(1)
	}
}

type source struct{ path, signer, head string }

func (s *source) flags(f *flag.FlagSet, prefix string) {
	f.StringVar(&s.path, prefix+"journal", "", "journal path")
	f.StringVar(&s.signer, prefix+"signer", "", "pinned public key")
	f.StringVar(&s.head, prefix+"head", "", "pinned terminal digest")
}
func (s source) load() (*cs.History, error) {
	if s.path == "" || s.signer == "" || s.head == "" {
		return nil, errors.New("journal, signer and head are all required")
	}
	// Check before opening to avoid devices, then verify the pinned descriptor.
	// Nonblocking mode also prevents waiting on a substituted FIFO.
	leaf, err := os.Lstat(s.path)
	if err != nil || !leaf.Mode().IsRegular() || leaf.Size() > cs.MaxJournalBytes {
		return nil, errors.New("expected a bounded regular journal")
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(leaf, info) || !info.Mode().IsRegular() || info.Size() > cs.MaxJournalBytes {
		return nil, errors.New("expected a bounded regular journal")
	}
	return cs.Verify(f, cs.Pin{Signer: s.signer, Head: s.head})
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	action := args[0]
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	var src, parent source
	var key, root, grant, name string
	var offset int64
	switch action {
	case "help", "--help", "-h":
		_, err := fmt.Fprintln(out, usage)
		return err
	case "keygen", "observe":
		f.StringVar(&key, "key", "", "absolute private key path")
		if action == "observe" {
			f.StringVar(&src.path, "journal", "", "absolute new journal path")
		}
	case "trace", "verify":
		src.flags(f, "")
		f.StringVar(&grant, "grant", "", "expected grant digest")
		if action == "trace" {
			f.StringVar(&name, "path", "", "relative file path")
			f.Int64Var(&offset, "offset", -1, "zero-based byte offset")
		}
	case "demo":
		if len(args) != 1 {
			return errors.New("demo takes no arguments")
		}
		return demo(ctx, out)
	default:
		return errors.New(usage)
	}
	if action != "keygen" {
		parent.flags(f, "parent-")
	}
	if action == "observe" || action == "verify" {
		f.StringVar(&root, "root", "", "workspace root")
	}
	if err := f.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	enc := json.NewEncoder(out)
	if action == "keygen" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		defer clear(priv)
		if err := writeKey(key, priv.Seed()); err != nil {
			return err
		}
		return enc.Encode(map[string]string{"signer": hex.EncodeToString(pub)})
	}
	var prev *cs.History
	var err error
	if parent != (source{}) {
		prev, err = parent.load()
		if err != nil {
			return fmt.Errorf("verify parent: %w", err)
		}
	}
	if root != "" {
		if !filepath.IsAbs(root) || root == "/" || filepath.Clean(root) != root {
			return errors.New("root must be a canonical absolute directory below /")
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil || resolved != root {
			return errors.New("root must exist and contain no symbolic links")
		}
	}
	if action == "observe" {
		if root == "" || inside(root, key) || inside(root, src.path) {
			return errors.New("root required, keep key and journal outside workspace")
		}
		return observe(ctx, in, enc, root, key, src.path, prev)
	}
	h, err := src.load()
	if err != nil {
		return err
	}
	if grant != "" && grant != h.Binding().Grant {
		return errors.New("grant mismatch")
	}
	chain := []*cs.History{h}
	if prev != nil {
		if err := h.CheckParent(prev); err != nil {
			return err
		}
		chain = append(chain, prev)
	}
	if action == "trace" {
		res, err := cs.Trace(name, offset, chain...)
		if err != nil {
			return err
		}
		return enc.Encode(res)
	}
	if root != "" {
		if err := h.CheckWorkspace(ctx, root); err != nil {
			return err
		}
	}
	return enc.Encode(h.Ack())
}

func inside(root, p string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// Open each component without following links. Requiring private, operator-
// owned state prevents another local user from substituting keys or journals.
func stateFile(p string, create bool) (*os.File, error) {
	return openPrivateState(p, create, nil)
}

func openPrivateState(p string, create bool, workspace *unix.Stat_t) (*os.File, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return nil, errors.New("expected canonical absolute state file")
	}
	dir := filepath.Dir(p)
	const dirFlags = unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_RDONLY
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(dir[1:], "/") {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
		// A lexical prefix cannot detect aliases on a case-insensitive
		// filesystem. Compare the actual directory identities before any
		// key is read or journal is created.
		if workspace != nil {
			var part unix.Stat_t
			if unix.Fstat(fd, &part) != nil || part.Dev == workspace.Dev && part.Ino == workspace.Ino {
				unix.Close(fd)
				return nil, errors.New("state must be outside the workspace")
			}
		}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return nil, errors.New("state directory must be owned by the caller and mode 0700")
	}
	flags := unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY
	if create {
		flags |= unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY
	} else {
		flags |= unix.O_RDONLY
	}
	item, err := unix.Openat(fd, filepath.Base(p), flags, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(item), p)
	if unix.Fstat(item, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || (st.Mode&07777 != 0600 && st.Mode&07777 != 0400) {
		file.Close()
		return nil, errors.New("require a private, singly linked regular state file")
	}
	if create {
		if err := unix.Fsync(fd); err != nil {
			file.Close()
			return nil, err
		}
	}
	return file, nil
}
func writeKey(p string, seed []byte) error {
	f, err := stateFile(p, true)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(seed); err != nil {
		return err
	}
	return f.Sync()
}

func observe(ctx context.Context, in io.Reader, out *json.Encoder, root, key, path string, prev *cs.History) error {
	var workspace unix.Stat_t
	if unix.Lstat(root, &workspace) != nil || workspace.Mode&unix.S_IFMT != unix.S_IFDIR {
		return errors.New("expected an existing workspace directory")
	}
	f, err := openPrivateState(key, false, &workspace)
	if err != nil {
		return err
	}
	seed, err := io.ReadAll(io.LimitReader(f, ed25519.SeedSize+1))
	f.Close()
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("invalid signing key")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(priv)
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 1<<20)
	var b cs.Binding
	if err := request(lines, &b); err != nil {
		return err
	}
	j, err := openPrivateState(path, true, &workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	o, ack, err := cs.Start(ctx, j, priv, root, b, prev)
	if err != nil {
		return err
	}
	if err := out.Encode(ack); err != nil {
		return err
	}
	for {
		var req struct {
			Event string `json:"event"`
		}
		if err := request(lines, &req); err != nil {
			return err
		}
		ack, err = o.Observe(ctx, req.Event)
		if err != nil {
			return err
		}
		if err := out.Encode(ack); err != nil {
			return err
		}
		if req.Event != "checkpoint" {
			return nil
		}
	}
}

func request(lines *bufio.Scanner, out any) error {
	if !lines.Scan() {
		if err := lines.Err(); err != nil {
			return err
		}
		return errors.New("missing event, journal incomplete")
	}
	b := lines.Bytes()
	if !utf8.Valid(b) {
		return errors.New("invalid UTF-8 in observation request")
	}
	if err := checkJSON(json.NewDecoder(bytes.NewReader(b)), 0); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}

// The standard decoder can otherwise silently merge repeated object keys.
func checkJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("request nested too deeply")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	if t == nil {
		return errors.New("null field")
	}
	if t != json.Delim('{') && t != json.Delim('[') {
		return nil
	}
	seen := make(map[string]bool)
	for d.More() {
		if t == json.Delim('{') {
			k, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := k.(string)
			if !ok || name != strings.ToLower(name) || !asciiField(name) || seen[name] {
				return errors.New("ambiguous field")
			}
			seen[name] = true
		}
		if err := checkJSON(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

// encoding/json also folds non-ASCII equivalents of ASCII letters. Require
// the literal wire spelling before checking duplicate field names.
func asciiField(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
