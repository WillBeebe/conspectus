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
	"github.com/WillBeebe/conspectus/internal/faricli"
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
	if chk, err := faricli.TryConspectusVerifySourceReq(s.path, s.signer, s.head); err != nil {
		return nil, err
	} else if !chk.Ok {
		return nil, errors.New(chk.ErrorMsg)
	}
	// Check before opening to avoid devices, then verify the pinned descriptor.
	// Nonblocking mode also prevents waiting on a substituted FIFO.
	leaf, err := os.Lstat(s.path)
	if err != nil {
		return nil, errors.New("expected a bounded regular journal")
	}
	if chk, cerr := faricli.TryConspectusVerifySourceStat(leaf.Mode().IsRegular(), true, leaf.Size(), cs.MaxJournalBytes); cerr != nil {
		return nil, cerr
	} else if !chk.Ok {
		return nil, errors.New(chk.ErrorMsg)
	}
	f, err := os.OpenFile(s.path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("expected a bounded regular journal")
	}
	if chk, cerr := faricli.TryConspectusVerifySourceStat(info.Mode().IsRegular(), os.SameFile(leaf, info), info.Size(), cs.MaxJournalBytes); cerr != nil {
		return nil, cerr
	} else if !chk.Ok {
		return nil, errors.New(chk.ErrorMsg)
	}
	return cs.Verify(f, cs.Pin{Signer: s.signer, Head: s.head})
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	var action string
	if len(args) > 0 {
		action = args[0]
	}
	plan, cerr := faricli.TryConspectusCliPlanAction(int64(len(args)), action)
	if cerr != nil {
		return errors.New(usage)
	}
	if !plan.Valid {
		if plan.ErrorMsg == "usage" {
			return errors.New(usage)
		}
		return errors.New(plan.ErrorMsg)
	}
	if plan.IsHelp {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	if plan.IsDemo {
		return demo(ctx, out)
	}
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	var src, parent source
	var key, root, grant, name string
	var offset int64
	if plan.NeedKeyFlag {
		f.StringVar(&key, "key", "", "absolute private key path")
	}
	if plan.NeedJournalFlag {
		f.StringVar(&src.path, "journal", "", "absolute new journal path")
	}
	if plan.NeedSrcFlags {
		src.flags(f, "")
		f.StringVar(&grant, "grant", "", "expected grant digest")
		if action == "trace" {
			f.StringVar(&name, "path", "", "relative file path")
			f.Int64Var(&offset, "offset", -1, "zero-based byte offset")
		}
	}
	if plan.NeedParentFlags {
		parent.flags(f, "parent-")
	}
	if plan.NeedRootFlag {
		f.StringVar(&root, "root", "", "workspace root")
	}
	if err := f.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	post, perr := faricli.TryConspectusCliPostParseAction(action, int64(f.NArg()))
	if perr != nil {
		return perr
	}
	if !post.Ok {
		return errors.New(post.ErrorMsg)
	}
	enc := json.NewEncoder(out)
	if post.IsKeygen {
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
	if hasParent, _ := faricli.TryConspectusCliHasParentSource(parent.path != "", parent.signer != "", parent.head != ""); hasParent {
		prev, err = parent.load()
		if err != nil {
			return fmt.Errorf("verify parent: %w", err)
		}
	}
	if root != "" {
		if chk, err := faricli.TryConspectusCliCheckRoot(root, filepath.Clean(root)); err != nil || !chk.Ok {
			return errors.New("root must be a canonical absolute directory below /")
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return errors.New("root must exist and contain no symbolic links")
		}
		if chk, cerr := faricli.TryConspectusCliCheckRootEval(resolved, root); cerr != nil || !chk.Ok {
			return errors.New("root must exist and contain no symbolic links")
		}
	}
	if post.IsObserve {
		if chk, err := faricli.TryConspectusCliCheckObservePaths(root, key, src.path); err != nil || !chk.Ok {
			return errors.New("root required, keep key and journal outside workspace")
		}
		return observe(ctx, in, enc, root, key, src.path, prev)
	}
	h, err := src.load()
	if err != nil {
		return err
	}
	if chk, err := faricli.TryConspectusCliCheckGrant(grant, h.Binding().Grant); err != nil || !chk.Ok {
		return errors.New("grant mismatch")
	}
	chain := []*cs.History{h}
	if prev != nil {
		if err := h.CheckParent(prev); err != nil {
			return err
		}
		chain = append(chain, prev)
	}
	if post.IsTrace {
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

// Open each component without following links. Requiring private, operator-
// owned state prevents another local user from substituting keys or journals.
func stateFile(p string, create bool) (*os.File, error) {
	return openPrivateState(p, create, nil)
}

func openPrivateState(p string, create bool, workspace *unix.Stat_t) (*os.File, error) {
	var cleanP string
	if filepath.IsAbs(p) {
		cleanP = filepath.Clean(p)
	}
	if chk, err := faricli.TryConspectusCliCheckStatePath(p, cleanP); err != nil || !chk.Ok {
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
			if unix.Fstat(fd, &part) != nil {
				unix.Close(fd)
				return nil, errors.New("state must be outside the workspace")
			}
			if sameDevIno, derr := faricli.TryConspectusCliSameDevIno(part.Dev, part.Ino, workspace.Dev, workspace.Ino); derr != nil || sameDevIno {
				unix.Close(fd)
				return nil, errors.New("state must be outside the workspace")
			}
		}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, errors.New("state directory must be owned by the caller and mode 0700")
	}
	if chk, cerr := faricli.TryConspectusCliCheckDirStat(st.Uid, uint32(os.Geteuid()), uint32(st.Mode&0777)); cerr != nil {
		return nil, cerr
	} else if !chk.Ok {
		return nil, errors.New(chk.ErrorMsg)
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
	if unix.Fstat(item, &st) != nil {
		file.Close()
		return nil, errors.New("require a private, singly linked regular state file")
	}
	if chk, cerr := faricli.TryConspectusCliCheckFileStat(st.Mode&unix.S_IFMT == unix.S_IFREG, st.Uid, uint32(os.Geteuid()), uint64(st.Nlink), uint32(st.Mode&07777)); cerr != nil {
		file.Close()
		return nil, cerr
	} else if !chk.Ok {
		file.Close()
		return nil, errors.New(chk.ErrorMsg)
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
	lstatOK := unix.Lstat(root, &workspace) == nil
	if chk, cerr := faricli.TryConspectusCliCheckWorkspaceDir(lstatOK, lstatOK && workspace.Mode&unix.S_IFMT == unix.S_IFDIR); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	f, err := openPrivateState(key, false, &workspace)
	if err != nil {
		return err
	}
	seed, err := io.ReadAll(io.LimitReader(f, ed25519.SeedSize+1))
	f.Close()
	if err != nil {
		return errors.New("invalid signing key")
	}
	if chk, cerr := faricli.TryConspectusCliCheckObserveKeyLen(int64(len(seed)), ed25519.SeedSize); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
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
		if cont, cerr := faricli.TryConspectusCliObserveContinue(req.Event); cerr != nil || !cont {
			return nil
		}
	}
}

func request(lines *bufio.Scanner, out any) error {
	if !lines.Scan() {
		if err := lines.Err(); err != nil {
			return err
		}
		if chk, cerr := faricli.TryConspectusCliCheckScannerEof(false); cerr != nil {
			return cerr
		} else {
			return errors.New(chk.ErrorMsg)
		}
	}
	b := lines.Bytes()
	if chk, cerr := faricli.TryConspectusCliCheckRequestUtf8(utf8.Valid(b), true); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	if err := checkJSON(json.NewDecoder(bytes.NewReader(b)), 0); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if chk, cerr := faricli.TryConspectusCliCheckRequestUtf8(true, d.Decode(new(any)) == io.EOF); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	return nil
}

// The standard decoder can otherwise silently merge repeated object keys.
func checkJSON(d *json.Decoder, depth int) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	if chk, cerr := faricli.TryConspectusCliCheckJsonKeyTokens(nil, int64(depth), t == nil, true); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	dk, derr := faricli.TryConspectusCliClassifyJsonDelim(t == json.Delim('{'), t == json.Delim('['))
	if derr != nil || !dk.F0 {
		return derr
	}
	var keys []string
	for d.More() {
		if dk.F1 {
			k, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := k.(string)
			if !ok {
				return errors.New("ambiguous field")
			}
			keys = append(keys, name)
		}
		if err := checkJSON(d, depth+1); err != nil {
			return err
		}
	}
	if dk.F1 {
		if chk, err := faricli.TryConspectusCliCheckJsonKeyTokens(keys, int64(depth), false, true); err != nil || !chk.Ok {
			return errors.New("ambiguous field")
		}
	}
	_, err = d.Token()
	return err
}
