package conspectus

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxJournalBytes = 64 << 20
	MaxRecords      = 4096
	signDomain      = "conspectus/record/v1\x00"
	headDomain      = "conspectus/head/v1\x00"
	viewDomain      = "conspectus/view/v1\x00"
)

func digest(domain string, b []byte) string {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func canonicalHex(s string, n int) bool {
	if len(s) != 2*n || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (p Pin) valid() bool {
	return canonicalHex(p.Signer, ed25519.PublicKeySize) && canonicalHex(p.Head, sha256.Size)
}
func (b Binding) validate() error {
	if b.Agent == "" || b.Session == "" || !canonicalHex(b.Grant, sha256.Size) || (b.Reservation == "") != (b.Fence == 0) {
		return errors.New("require session, agent, SHA-256 grant and paired reservation/fence")
	}
	for _, s := range []string{b.Agent, b.Session, b.Run, b.Node, b.Task, b.Protocol, b.Reservation} {
		if !utf8.ValidString(s) || len(s) > 512 || strings.TrimSpace(s) != s || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return errors.New("invalid binding identifier")
		}
	}
	return ValidateScopes(b.Scopes)
}

// History is returned only after every line, the final event and both pins
// have verified. Accessors return values or detached copies.
type History struct {
	ack      Ack
	binding  Binding
	parent   *Pin
	original string
	files    map[string]File
	steps    []step
}

type step struct {
	ack     Ack
	timeNS  int64
	changes []Change
}

func (h *History) Ack() Ack { return h.ack }
func (h *History) Binding() Binding {
	b := h.binding
	b.Scopes = slices.Clone(b.Scopes)
	return b
}

func view(files map[string]File) string {
	list := make([]File, 0, len(files))
	for _, key := range slices.Sorted(maps.Keys(files)) {
		list = append(list, files[key])
	}
	b, _ := json.Marshal(list)
	return digest(viewDomain, b)
}

type scopeMap map[string]Scope

func (sc scopeMap) access(name string) string {
	if g, ok := sc[name]; ok && g.Kind == "file" {
		return g.Access
	}
	for parent := path.Dir(name); ; parent = path.Dir(parent) {
		if g, ok := sc[parent]; ok && g.Kind != "file" {
			return g.Access
		}
		if parent == "." {
			return ""
		}
	}
}

func validFile(f File) bool {
	return ValidPath(f.Path) && f.Mode <= 07777 && f.Size >= 0 && f.Size <= MaxCaptureBytes && canonicalHex(f.SHA256, sha256.Size) &&
		(f.Size != 0 || f.SHA256 == fileDigest(nil))
}

func (c Change) apply(files map[string]File, sc scopeMap) error {
	if !ValidPath(c.Path) || sc.access(c.Path) != "read_write" {
		return fmt.Errorf("changed path outside writable scope: %q", c.Path)
	}
	old, has := files[c.Path]
	if (c.Before != nil) != has || has && old != *c.Before || c.Before == nil && c.After == nil {
		return errors.New("change does not extend prior file")
	}
	var next File
	if c.After != nil {
		next = *c.After
		if !validFile(next) || next.Path != c.Path || old == next {
			return errors.New("invalid new file")
		}
	}
	if c.Offset < 0 || c.Offset > old.Size || c.Offset > next.Size ||
		c.Removed < 0 || c.Removed > old.Size-c.Offset || c.Inserted < 0 || c.Inserted > next.Size-c.Offset ||
		old.Size-c.Removed != next.Size-c.Inserted {
		return errors.New("invalid changed byte range")
	}
	if has && c.After != nil {
		sameBytes := old.SHA256 == next.SHA256
		if sameBytes && (c.Offset != 0 || c.Removed != 0 || c.Inserted != 0) || !sameBytes && c.Removed == 0 && c.Inserted == 0 {
			return errors.New("inconsistent change and file digest")
		}
	}
	if c.After == nil {
		delete(files, c.Path)
	} else {
		files[c.Path] = next
	}
	return nil
}

func terminal(event string) bool {
	return event == "complete" || event == "failed" || event == "cancelled"
}

// advance consumes one record in an isolated state. A validation error
// invalidates the entire reader/writer, even if an earlier prefix was valid.
func (h *History) advance(r Record) error {
	if r.Version != 1 || r.Sequence != len(h.steps)+1 || r.Sequence > MaxRecords || (r.Sequence == MaxRecords && !terminal(r.Event)) || r.Previous != h.ack.Head ||
		r.TimeNS <= 0 || terminal(h.ack.Event) || !canonicalHex(r.Signer, ed25519.PublicKeySize) {
		return errors.New("invalid event order, version or predecessor")
	}
	if r.Sequence == 1 {
		if r.Event != "activate" || r.Binding == nil || len(r.Changes) != 0 || r.Parent != nil && !r.Parent.valid() {
			return errors.New("invalid activation")
		}
		if err := r.Binding.validate(); err != nil {
			return err
		}
		h.binding = *r.Binding
		h.parent = r.Parent
		h.files = make(map[string]File)
	} else if r.Binding != nil || r.Parent != nil || len(r.Files) != 0 || r.Signer != h.ack.Signer ||
		r.TimeNS < h.steps[len(h.steps)-1].timeNS || r.Event != "checkpoint" && !terminal(r.Event) {
		return errors.New("invalid checkpoint or terminal event")
	}
	sc := scopeMap{}
	for _, g := range h.binding.Scopes {
		sc[g.Path] = g
	}
	previous := ""
	for _, f := range r.Files {
		if f.Path <= previous || !validFile(f) || sc.access(f.Path) == "" {
			return errors.New("unordered, invalid or out-of-scope file")
		}
		h.files[f.Path] = f
		previous = f.Path
	}
	for _, c := range r.Changes {
		if c.Path <= previous {
			return errors.New("unordered or duplicate change")
		}
		if err := c.apply(h.files, sc); err != nil {
			return err
		}
		previous = c.Path
	}
	var total int64
	var paths int
	for name, f := range h.files {
		total += f.Size
		paths += len(name)
		if total > MaxCaptureBytes || paths > MaxManifestPathsBytes || len(h.files) > MaxEntries {
			return errors.New("workspace exceeds limits")
		}
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			if _, ok := h.files[p]; ok {
				return errors.New("file used as directory")
			}
		}
	}
	if r.Sequence == 1 {
		h.original = view(h.files)
	}
	return nil
}

func (h *History) accept(r Record, line []byte) Ack {
	h.ack = Ack{Pin: Pin{Signer: r.Signer, Head: digest(headDomain, line)}, Sequence: r.Sequence, Event: r.Event}
	h.steps = append(h.steps, step{h.ack, r.TimeNS, r.Changes})
	return h.ack
}

// Verify requires an independent signer and terminal head. Headers in a log
// cannot supply their own trust root. Exact canonical JSON also rejects
// ignored fields, duplicate fields, reordered fields and trailing data.
func Verify(src io.Reader, pin Pin) (*History, error) {
	if !pin.valid() {
		return nil, errors.New("expected a pinned Ed25519 public key and terminal SHA-256 head")
	}
	pub, _ := hex.DecodeString(pin.Signer)
	in := bufio.NewReader(io.LimitReader(src, MaxJournalBytes+1))
	h := new(History)
	size := 0
	for {
		line, err := in.ReadBytes('\n')
		size += len(line)
		if size > MaxJournalBytes {
			return nil, errors.New("journal too large")
		}
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("truncated or unreadable journal: %w", err)
		}
		line = line[:len(line)-1]
		var env envelope
		if json.Unmarshal(line, &env) != nil {
			return nil, errors.New("invalid record JSON")
		}
		canonical, _ := json.Marshal(env)
		if !bytes.Equal(canonical, line) || !canonicalHex(env.Signature, ed25519.SignatureSize) || env.Record.Signer != pin.Signer {
			return nil, errors.New("unexpected signer or noncanonical record")
		}
		sig, _ := hex.DecodeString(env.Signature)
		payload, _ := json.Marshal(env.Record)
		if !ed25519.Verify(pub, append([]byte(signDomain), payload...), sig) {
			return nil, errors.New("signature mismatch")
		}
		if err := h.advance(env.Record); err != nil {
			return nil, err
		}
		if env.Record.View != view(h.files) {
			return nil, errors.New("workspace digest mismatch")
		}
		h.accept(env.Record, line)
	}
	if !terminal(h.ack.Event) || h.ack.Pin != pin {
		return nil, errors.New("journal incomplete or terminal pin mismatch")
	}
	return h, nil
}
