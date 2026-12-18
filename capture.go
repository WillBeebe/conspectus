package conspectus

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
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
	return name != "." && len(name) <= MaxPathBytes && fs.ValidPath(name) &&
		strings.Count(name, "/") < MaxDepth && !strings.ContainsRune(name, '\\') &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}

// ValidateScopes accepts an explicitly empty slice as a view with no files.
// A grant is a literal file, directory, or repository. No patterns or nested
// grants are supported. A "." scope includes the whole root, including .git.
func ValidateScopes(scopes []Scope) error {
	if scopes == nil || len(scopes) > MaxScopes {
		return fmt.Errorf("explicit scopes required (at most %d)", MaxScopes)
	}
	seen := make(map[string]bool, len(scopes))
	for i, s := range scopes {
		if s.Kind != "file" && s.Kind != "directory" && s.Kind != "repo" {
			return fmt.Errorf("scope %d: unknown kind", i)
		}
		if s.Access != "read" && s.Access != "read_write" {
			return fmt.Errorf("scope %d: unknown access", i)
		}
		if s.Path == "." && s.Kind != "file" {
			if len(scopes) > 1 {
				return errors.New("root scope overlaps another grant")
			}
			continue
		}
		if !ValidPath(s.Path) || strings.ContainsAny(s.Path, "*?[]") || strings.TrimSpace(s.Path) != s.Path {
			return fmt.Errorf("scope %d: invalid relative path", i)
		}
		if seen[s.Path] {
			return fmt.Errorf("duplicate scope %q", s.Path)
		}
		seen[s.Path] = true
	}
	for _, s := range scopes {
		for p := path.Dir(s.Path); p != "."; p = path.Dir(p) {
			if seen[p] {
				return fmt.Errorf("scope %q overlaps %q", p, s.Path)
			}
		}
	}
	return nil
}

func fileDigest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Diff computes a single replacement per changed path in lexical order.
// Common prefix and suffix bytes are excluded without overlap. Multiple
// edits can therefore include unchanged bytes between them. This convention
// makes no claim about which actual writes produced the final bytes.
// Missing or inconsistent file content widens a change to a full replacement.
func Diff(oldData, newData map[string][]byte, oldFiles, newFiles []File) []Change {
	byPath := make(map[string]Change, len(oldFiles)+len(newFiles))
	for _, f := range oldFiles {
		byPath[f.Path] = Change{Path: f.Path, Before: &f}
	}
	for _, f := range newFiles {
		c := byPath[f.Path]
		c.Path, c.After = f.Path, &f
		byPath[f.Path] = c
	}
	changes := []Change{}
	for _, name := range slices.Sorted(maps.Keys(byPath)) {
		c := byPath[name]
		switch {
		case c.Before == nil:
			c.Inserted = c.After.Size
		case c.After == nil:
			c.Removed = c.Before.Size
		case *c.Before == *c.After:
			continue
		case c.Before.SHA256 == c.After.SHA256 && c.Before.Size == c.After.Size:
			// A permission-only change leaves every byte in place.
		default:
			c.Removed, c.Inserted = c.Before.Size, c.After.Size
			a, b := oldData[name], newData[name]
			if int64(len(a)) == c.Before.Size && int64(len(b)) == c.After.Size &&
				fileDigest(a) == c.Before.SHA256 && fileDigest(b) == c.After.SHA256 {
				for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
					a, b = a[1:], b[1:]
					c.Offset++
				}
				for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
					a, b = a[:len(a)-1], b[:len(b)-1]
				}
				c.Removed, c.Inserted = int64(len(a)), int64(len(b))
			}
		}
		changes = append(changes, c)
	}
	return changes
}
