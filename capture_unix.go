//go:build linux || darwin

package conspectus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/WillBeebe/conspectus/internal/faricli"
)

const captureFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY

type observation struct {
	data               map[string][]byte
	files              []File
	seen               map[uint64]bool
	entries, pathBytes int
	size               int64
}

// Capture reads only the supplied scopes. A missing file leaf is absent from
// the manifest so that creation and deletion are observable. Parents and
// directory grants must exist. A repo includes its local .git directory.
// Use a quiescent workspace: descriptor and metadata checks catch many
// concurrent changes, but a directory walk is not an atomic filesystem snapshot.
func Capture(ctx context.Context, root string, scopes []Scope) (map[string][]byte, []File, error) {
	if err := ValidateScopes(scopes); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	fd, err := openCaptureRoot(root)
	if err != nil {
		return nil, nil, fmt.Errorf("open workspace: %w", err)
	}
	defer unix.Close(fd)
	o := observation{data: make(map[string][]byte), files: []File{}, seen: make(map[uint64]bool)}
	for _, s := range scopes {
		if err := o.captureScope(ctx, fd, s); err != nil {
			return nil, nil, fmt.Errorf("capture %q: %w", s.Path, err)
		}
	}
	slices.SortFunc(o.files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return o.data, o.files, nil
}

// The workspace itself may be a separate volume. Resolve every root
// component without links, then enforce same-mount descent inside the root.
func openCaptureRoot(root string) (int, error) {
	if chk, err := faricli.TryConspectusCliCheckRoot(root, filepath.Clean(root)); err != nil || !chk.Ok {
		return -1, errors.New("canonical absolute directory below / required")
	}
	const flags = captureFlags | unix.O_DIRECTORY
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, err
	}
	for name := range strings.SplitSeq(root[1:], "/") {
		next, err := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func (o *observation) captureScope(ctx context.Context, root int, s Scope) error {
	// Descend directly to the grant. Never enumerate its ancestors.
	parts := strings.Split(s.Path, "/")
	parent := root
	for _, name := range parts[:len(parts)-1] {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := openEntry(parent, name, captureFlags|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer unix.Close(next)
		parent = next
	}
	return o.entry(ctx, parent, parts[len(parts)-1], s.Path, s.Kind)
}

func sameEntry(a, b *unix.Stat_t) bool {
	ok, err := faricli.TryConspectusCaptureSameEntry(
		a.Dev == b.Dev, a.Ino == b.Ino, a.Mode == b.Mode, a.Nlink == b.Nlink,
		a.Size == b.Size, a.Mtim == b.Mtim, a.Ctim == b.Ctim,
	)
	return err == nil && ok
}

// An empty kind means this is a descendant of a directory grant. Only an
// explicitly named file leaf may be absent. A vanished descendant is a race.
func (o *observation) entry(ctx context.Context, parent int, name, rel, kind string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	o.entries++
	o.pathBytes += len(rel)
	if chk, cerr := faricli.TryConspectusCaptureEntryCheck(faricli.CaptureEntryCheckInF5{
		Entries: int64(o.entries), MaxEntries: MaxEntries,
		PathBytes: int64(o.pathBytes), MaxPathBytes: MaxManifestPathsBytes,
		IsRootDot: rel == ".", ValidRel: ValidPath(rel),
	}); cerr != nil || !chk.Ok {
		return errors.New("invalid path or workspace traversal limit exceeded")
	}
	var initial, current unix.Stat_t
	err := unix.Fstatat(parent, name, &initial, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if kind == "file" && errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	fchk, ferr := faricli.TryConspectusCaptureFileStatCheck(faricli.CaptureFileStatInF5{
		IsDir: initial.Mode&unix.S_IFMT == unix.S_IFDIR, IsReg: initial.Mode&unix.S_IFMT == unix.S_IFREG,
		GrantKind: kind, Nlink: uint64(initial.Nlink), FileSize: initial.Size, RemainingBytes: MaxCaptureBytes - o.size,
	})
	if ferr != nil {
		return ferr
	}
	if !fchk.Ok {
		return errors.New(fchk.ErrorMsg)
	}
	flags := captureFlags
	if fchk.WantDir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := openEntry(parent, name, flags)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	if err := unix.Fstat(fd, &current); err != nil {
		return err
	}
	if chk, cerr := faricli.TryConspectusCapturePostOpenCheck(sameEntry(&initial, &current), o.seen[current.Ino]); cerr != nil {
		return cerr
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	o.seen[current.Ino] = true
	if fchk.WantDir {
		if fchk.CheckRepoGit {
			var git unix.Stat_t
			if unix.Fstatat(fd, ".git", &git, unix.AT_SYMLINK_NOFOLLOW) != nil || git.Mode&unix.S_IFMT != unix.S_IFDIR {
				return errors.New("repository requires a local .git directory")
			}
		}
		if err := o.children(ctx, f, rel); err != nil {
			return err
		}
	} else {
		buf := make([]byte, initial.Size)
		for rest := buf; len(rest) > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, err := io.ReadFull(f, rest[:min(len(rest), 64<<10)])
			if err != nil {
				return err
			}
			rest = rest[n:]
		}
		var more [1]byte
		n, rerr := f.Read(more[:])
		if chk, cerr := faricli.TryConspectusCaptureRegPostReadCheck(int64(n), rerr == io.EOF); cerr != nil {
			return cerr
		} else if !chk.Ok {
			return errors.New(chk.ErrorMsg)
		}
		o.size += initial.Size
		o.data[rel] = buf
		o.files = append(o.files, File{Path: rel, Size: initial.Size, Mode: uint32(initial.Mode) & 0o7777, SHA256: fileDigest(buf)})
	}
	if err := unix.Fstatat(parent, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameEntry(&initial, &current) {
		return errors.New("workspace changed during capture")
	}
	return nil
}

func (o *observation) children(ctx context.Context, f *os.File, rel string) error {
	for {
		names, err := f.Readdirnames(128)
		if err != nil && err != io.EOF {
			return err
		}
		for _, name := range names {
			child := path.Join(rel, name)
			if err := o.entry(ctx, int(f.Fd()), name, child, ""); err != nil {
				return fmt.Errorf("entry %q: %w", name, err)
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}
