//go:build linux || darwin

package conspectus

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func captureTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func captureWrite(t *testing.T, base, name, text string) {
	t.Helper()
	file := filepath.Join(base, name)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureValidatesScopes(t *testing.T) {
	dir := Scope{"directory", "dir", "read"}
	file := Scope{"file", "dir/child", "read_write"}
	for _, bad := range [][]Scope{
		nil, {file, file}, {dir, file}, {file, dir},
		{{"repo", ".", "read"}, dir},
		{{"file", ".", "read"}},
		{{"device", "data", "read"}},
		{{"file", "data", "write"}},
		make([]Scope, MaxScopes+1),
	} {
		if err := ValidateScopes(bad); err == nil {
			t.Fatalf("accepted %d invalid scopes", len(bad))
		}
	}
	for _, bad := range []string{"", "a\\b", "/a", "../a", "a/..", "./a", "a//b", "a/", "src/*.txt", "a\x00", "a\n", "a\xff", strings.Repeat("a/", MaxDepth) + "b", strings.Repeat("a", MaxPathBytes+1)} {
		if err := ValidateScopes([]Scope{{"file", bad, "read"}}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if err := ValidateScopes([]Scope{dir, {"file", "directory/other", "read"}}); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureDirectScopesSortAndObserveAbsence(t *testing.T) {
	root := captureTemp(t)
	captureWrite(t, root, "z/leaf", "abc")
	captureWrite(t, root, "dir/sub/inner", "")
	captureWrite(t, root, "dir/a", "alpha")
	captureWrite(t, root, "z/private", "hidden")
	if err := os.Symlink("private", filepath.Join(root, "z/link")); err != nil {
		t.Fatal(err)
	}
	scopes := []Scope{{"file", "z/leaf", "read"}, {"file", "z/gone", "read_write"}, {"directory", "dir", "read_write"}}
	data, files, err := Capture(t.Context(), root, scopes)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 3 || len(files) != 3 || files[0].Path != "dir/a" || files[1].Path != "dir/sub/inner" || files[2].Path != "z/leaf" || string(data["z/leaf"]) != "abc" {
		t.Fatal(files)
	}
	if files[2].SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || files[2].Size != 3 || files[2].Mode != 0600 {
		t.Fatal(files[2])
	}
	slices.Reverse(scopes)
	data2, files2, err := Capture(t.Context(), root, scopes)
	if err != nil || !reflect.DeepEqual(files, files2) || !reflect.DeepEqual(data, data2) {
		t.Fatalf("nondeterministic capture %v", err)
	}
	if empty, manifest, err := Capture(t.Context(), root, []Scope{}); err != nil || len(empty) != 0 || len(manifest) != 0 || manifest == nil {
		t.Fatalf("deny-all manifest %v, %v", manifest, err)
	}
	captureWrite(t, root, "z/gone", "new")
	if err := os.Remove(filepath.Join(root, "z/leaf")); err != nil {
		t.Fatal(err)
	}
	current, manifest, err := Capture(t.Context(), root, scopes)
	if err != nil {
		t.Fatal(err)
	}
	d := Diff(data, current, files, manifest)
	if len(d) != 2 || d[0].Before != nil || d[0].Path != "z/gone" || d[0].Inserted != 3 || d[1].After != nil || d[1].Path != "z/leaf" || d[1].Removed != 3 {
		t.Fatal(d)
	}
}

func TestCaptureRepoRequiresLocalMetadata(t *testing.T) {
	root := captureTemp(t)
	scope := []Scope{{"repo", ".", "read"}}
	if _, _, err := Capture(t.Context(), root, scope); err == nil {
		t.Fatal("accepted missing .git")
	}
	captureWrite(t, root, ".git", "gitdir: ../other")
	if _, _, err := Capture(t.Context(), root, scope); err == nil {
		t.Fatal("accepted external .git")
	}
	if err := os.Remove(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, root, ".git/HEAD", "synthetic")
	captureWrite(t, root, "main", "abc")
	if _, files, err := Capture(t.Context(), root, scope); err != nil || len(files) != 2 || files[0].Path != ".git/HEAD" || files[1].Path != "main" {
		t.Fatalf("repo contents %v %v", files, err)
	}
}

func TestCaptureRefusesUnsafeEntriesAndPartialResults(t *testing.T) {
	root := captureTemp(t)
	captureWrite(t, root, "valid", "ok")
	captureWrite(t, root, "src/original", "sensitive")
	if err := os.Link(filepath.Join(root, "src/original"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("src", filepath.Join(root, "sym")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("valid", filepath.Join(root, "symfile")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, root, "large", "")
	if err := os.Truncate(filepath.Join(root, "large"), MaxCaptureBytes+1); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Scope{
		{"file", "symfile", "read"}, {"file", "sym/missing", "read"}, {"file", "alias", "read"},
		{"directory", "src", "read"}, {"directory", "sym", "read"}, {"file", "pipe", "read"},
		{"file", "large", "read"}, {"file", "src", "read"}, {"directory", "missing", "read"},
		{"file", "missing/leaf", "read"},
	} {
		data, files, err := Capture(t.Context(), root, []Scope{{"file", "valid", "read"}, bad})
		if err == nil || data != nil || files != nil {
			t.Fatalf("unsafe capture %+v", bad)
		}
	}
	for _, path := range []string{"/", ".", root + "/../", filepath.Join(root, "sym")} {
		if _, _, err := Capture(t.Context(), path, []Scope{}); err == nil {
			t.Fatalf("accepted root %q", path)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := Capture(ctx, root, []Scope{}); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

func TestDiffConservativeSplices(t *testing.T) {
	const name = "source"
	for _, tc := range []struct {
		a, b                      string
		offset, removed, inserted int64
	}{
		{"abc", "abXc", 2, 0, 1},
		{"aa", "aaa", 2, 0, 1},
		{"xabz", "xz", 1, 2, 0},
		{"aXcdYz", "aBcdSz", 1, 4, 4},
		{"\x00\xff", "\x00\x00", 1, 1, 1},
		{"è", "é", 1, 1, 1},
		{"", "a", 0, 0, 1},
	} {
		a, b := []byte(tc.a), []byte(tc.b)
		old, new := []File{{name, 0600, int64(len(a)), fileDigest(a)}}, []File{{name, 0600, int64(len(b)), fileDigest(b)}}
		changes := Diff(map[string][]byte{name: a}, map[string][]byte{name: b}, old, new)
		if len(changes) != 1 || changes[0].Offset != tc.offset || changes[0].Removed != tc.removed || changes[0].Inserted != tc.inserted {
			t.Fatalf("diff %q -> %q got %+v", tc.a, tc.b, changes)
		}
	}
	f := File{name, 0644, 5, fileDigest([]byte("alpha"))}
	if d := Diff(nil, nil, []File{f}, []File{f}); len(d) != 0 {
		t.Fatalf("unchanged diff: %v", d)
	}
	mode := f
	mode.Mode = 0600
	if d := Diff(nil, nil, []File{f}, []File{mode}); len(d) != 1 || d[0].Offset+d[0].Inserted+d[0].Removed != 0 {
		t.Fatalf("mode-only diff: %v", d)
	}
	changed := f
	changed.SHA256 = fileDigest([]byte("alpHa"))
	if d := Diff(nil, nil, []File{f}, []File{changed}); len(d) != 1 || d[0].Removed != 5 || d[0].Inserted != 5 {
		t.Fatalf("unsubstantiated range: %v", d)
	}
}
