package conspectus

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"

	"github.com/WillBeebe/conspectus/internal/farijournal"
)

// Bounds apply to one observation, before any bytes are signed or committed.
// MaxEntries counts directories as well as regular files.
const (
	MaxCaptureBytes       = 64 << 20
	MaxEntries            = 16_384
	MaxScopes             = 1_024
	MaxDepth              = 64
	MaxPathBytes          = 4_096
	MaxManifestPathsBytes = 4 << 20
)

// ValidPath checks the exact, portable spelling of a relative file path.
func ValidPath(name string) bool {
	ok, err := farijournal.TryConspectusValidPath(name)
	return err == nil && ok
}

// ValidateScopes accepts an explicitly empty slice as a view with no files.
// A grant is a literal file, directory, or repository. No patterns or nested
// grants are supported. A "." scope includes the whole root, including .git.
func ValidateScopes(scopes []Scope) error {
	chk, err := farijournal.TryConspectusValidateScopes(toF5Scopes(scopes), scopes == nil)
	if err != nil {
		return err
	}
	if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	return nil
}

func fileDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func chunkedCommonPrefix(a, b []byte) int64 {
	const chunk = 65536
	lim := min(len(a), len(b))
	var pref int
	for pref < lim {
		n := min(chunk, lim-pref)
		m, err := farijournal.TryConspectusCommonPrefixLen(a[pref:pref+n], b[pref:pref+n])
		if err != nil {
			return 0
		}
		pref += int(m)
		if int(m) < n {
			break
		}
	}
	return int64(pref)
}

func chunkedCommonSuffix(a, b []byte) int64 {
	const chunk = 65536
	endA, endB := len(a), len(b)
	var suf int
	for endA > 0 && endB > 0 {
		n := min(chunk, min(endA, endB))
		m, err := farijournal.TryConspectusCommonSuffixLen(a[endA-n:endA], b[endB-n:endB])
		if err != nil {
			return 0
		}
		suf += int(m)
		endA -= int(m)
		endB -= int(m)
		if int(m) < n {
			break
		}
	}
	return int64(suf)
}

// Diff computes a single replacement per changed path in lexical order.
// Common prefix and suffix bytes are excluded without overlap. Multiple
// edits can therefore include unchanged bytes between them. This convention
// makes no claim about which actual writes produced the final bytes.
// Missing or inconsistent file content widens a change to a full replacement.
func Diff(oldData, newData map[string][]byte, oldFiles, newFiles []File) []Change {
	changes, err := diffWithErr(oldData, newData, oldFiles, newFiles)
	if err != nil {
		panic(err)
	}
	return changes
}

func diffWithErr(oldData, newData map[string][]byte, oldFiles, newFiles []File) ([]Change, error) {
	type diffPair struct {
		hasBefore bool
		before    farijournal.FileF5
		hasAfter  bool
		after     farijournal.FileF5
	}
	byPath := make(map[string]diffPair, len(oldFiles)+len(newFiles))
	for _, f := range oldFiles {
		byPath[f.Path] = diffPair{hasBefore: true, before: toF5File(f)}
	}
	for _, f := range newFiles {
		p := byPath[f.Path]
		p.hasAfter, p.after = true, toF5File(f)
		byPath[f.Path] = p
	}
	changes := make([]Change, 0)
	for _, name := range slices.Sorted(maps.Keys(byPath)) {
		p := byPath[name]
		var hasMatch bool
		var pref, remA, remB int64
		if p.hasBefore && p.hasAfter && p.before != p.after && (p.before.Sha256 != p.after.Sha256 || p.before.Size != p.after.Size) {
			a, b := oldData[name], newData[name]
			if int64(len(a)) == p.before.Size && int64(len(b)) == p.after.Size &&
				fileDigest(a) == p.before.Sha256 && fileDigest(b) == p.after.Sha256 {
				hasMatch = true
				pref = chunkedCommonPrefix(a, b)
				suf := chunkedCommonSuffix(a[pref:], b[pref:])
				remA = int64(len(a)) - pref - suf
				remB = int64(len(b)) - pref - suf
			}
		}
		res, err := farijournal.TryConspectusBuildDiffChange(name, p.hasBefore, p.before, p.hasAfter, p.after, hasMatch, pref, remA, remB)
		if err != nil {
			return nil, err
		}
		if !res.F0 {
			continue
		}
		changes = append(changes, fromF5Change(res.F1))
	}
	return changes, nil
}
