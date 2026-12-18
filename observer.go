package conspectus

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// JournalSink must be new and private to this observation. Sync completes
// before each acknowledgement. A partial write invalidates the session.
type JournalSink interface {
	io.Writer
	Sync() error
}

// Observer belongs to one host process. Serialize calls and keep the writer,
// signing key and journal outside the worker's authority.
type Observer struct {
	out     JournalSink
	root    string
	key     ed25519.PrivateKey
	h       History
	current map[string][]byte
	files   []File
	size    int
	stopped bool
}

// Start captures the supplied scope. A parent, if present, must be a verified
// successful terminal history with the same file view and scope.
func Start(ctx context.Context, out JournalSink, key ed25519.PrivateKey, root string, b Binding, parent *History) (*Observer, Ack, error) {
	if len(key) != ed25519.PrivateKeySize || out == nil {
		return nil, Ack{}, errors.New("signer and journal required")
	}
	if err := b.validate(); err != nil {
		return nil, Ack{}, err
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	if !derived.Equal(key) {
		return nil, Ack{}, errors.New("inconsistent Ed25519 key")
	}
	b.Scopes = slices.Clone(b.Scopes)
	o := &Observer{out: out, root: root, key: derived}
	r := Record{Event: "activate", Binding: &b}
	if parent != nil {
		if parent.ack.Event != "complete" || !parent.ack.Pin.valid() || b.Session == parent.binding.Session || !slices.Equal(parent.binding.Scopes, b.Scopes) {
			return nil, Ack{}, errors.New("handoff requires a completed parent, new session and identical scopes")
		}
		pin := parent.ack.Pin
		r.Parent = &pin
	}
	ack, err := o.write(ctx, r, parent)
	if err != nil {
		return nil, Ack{}, err
	}
	return o, ack, nil
}

// Observe records checkpoint, complete, cancelled or failed. A terminal event
// or any error permanently closes this observer. Never resume an uncertain log.
func (o *Observer) Observe(ctx context.Context, event string) (Ack, error) {
	if o.stopped {
		return Ack{}, errors.New("observer is closed")
	}
	if !terminal(event) && event != "checkpoint" {
		o.stopped = true
		return Ack{}, errors.New("unexpected observation event")
	}
	return o.write(ctx, Record{Event: event}, nil)
}

func (o *Observer) write(ctx context.Context, r Record, parent *History) (ack Ack, err error) {
	o.stopped = true
	defer func() {
		if o.stopped {
			clear(o.key)
			o.current = nil
			o.files = nil
		}
	}()
	scopes := o.h.binding.Scopes
	if r.Binding != nil {
		scopes = r.Binding.Scopes
	}
	data, files, err := Capture(ctx, o.root, scopes)
	if err != nil {
		return Ack{}, err
	}
	r.Version = 1
	r.TimeNS = time.Now().UTC().UnixNano()
	r.Sequence = len(o.h.steps) + 1
	r.Signer = hex.EncodeToString(o.key.Public().(ed25519.PublicKey))
	r.Previous = o.h.ack.Head
	if r.Binding != nil {
		r.Files = files
	} else {
		r.Changes = Diff(o.current, data, o.files, files)
	}
	if err := o.h.advance(r); err != nil {
		return Ack{}, err
	}
	if parent != nil {
		if err := o.h.CheckParent(parent); err != nil {
			return Ack{}, err
		}
	}
	r.View = view(o.h.files)
	payload, err := json.Marshal(r)
	if err != nil {
		return Ack{}, err
	}
	sig := ed25519.Sign(o.key, append([]byte(signDomain), payload...))
	line, err := json.Marshal(envelope{r, hex.EncodeToString(sig)})
	if err != nil {
		return Ack{}, err
	}
	o.size += len(line) + 1
	if o.size > MaxJournalBytes {
		return Ack{}, errors.New("journal exceeds size bound")
	}
	if err := ctx.Err(); err != nil {
		return Ack{}, err
	}
	n, err := o.out.Write(append(line, '\n'))
	if err != nil {
		return Ack{}, err
	}
	if n != len(line)+1 {
		return Ack{}, io.ErrShortWrite
	}
	if err := o.out.Sync(); err != nil {
		return Ack{}, err
	}
	ack = o.h.accept(r, line)
	o.stopped = terminal(r.Event)
	if !o.stopped {
		o.current, o.files = data, files
	}
	return ack, nil
}

// CheckParent ties a receiver to a separately verified handoff. Equal signed
// roots cover path, content digest and permission bits of each observed file.
func (h *History) CheckParent(p *History) error {
	if p == nil || h.parent == nil || p.ack.Event != "complete" || *h.parent != p.ack.Pin ||
		h.binding.Session == p.binding.Session || !slices.Equal(h.binding.Scopes, p.binding.Scopes) || h.original != view(p.files) {
		return errors.New("parent pin, session, scope or workspace view mismatch")
	}
	return nil
}

// CheckWorkspace compares the current scoped regular files to the final view.
func (h *History) CheckWorkspace(ctx context.Context, root string) error {
	_, files, err := Capture(ctx, root, h.binding.Scopes)
	if err != nil {
		return err
	}
	if len(files) != len(h.files) {
		return errors.New("workspace file count mismatch")
	}
	for _, f := range files {
		if h.files[f.Path] != f {
			return fmt.Errorf("workspace mismatch for %q", f.Path)
		}
	}
	return nil
}

// Attribution locates the most recent observed replacement covering a byte.
// An activation origin stops at the edge of the evidence provided by the caller.
type Attribution struct {
	Ack
	Session string  `json:"session"`
	Agent   string  `json:"agent"`
	Grant   string  `json:"grant"`
	Path    string  `json:"path"`
	Offset  int64   `json:"offset"`
	Change  *Change `json:"change,omitempty"`
}

// Trace follows an offset backwards through signed replacements, newest
// history first. The position in the answer is relative to the origin event.
func Trace(name string, offset int64, histories ...*History) (Attribution, error) {
	if !ValidPath(name) || offset < 0 || len(histories) == 0 {
		return Attribution{}, errors.New("valid file, byte offset and verified history required")
	}
	for i, h := range histories {
		if h == nil || !terminal(h.ack.Event) {
			return Attribution{}, errors.New("unverified history")
		}
		if i > 0 {
			if err := histories[i-1].CheckParent(h); err != nil {
				return Attribution{}, err
			}
		}
	}
	for i, h := range histories {
		if offset >= h.files[name].Size {
			return Attribution{}, errors.New("byte outside observed file")
		}
		result := Attribution{Session: h.binding.Session, Agent: h.binding.Agent, Grant: h.binding.Grant, Path: name}
		for j := len(h.steps) - 1; j > 0; j-- {
			s := h.steps[j]
			for _, c := range s.changes {
				if c.Path != name || offset < c.Offset {
					continue
				}
				if offset < c.Offset+c.Inserted {
					result.Offset, result.Ack = offset, s.ack
					if c.Before != nil {
						v := *c.Before
						c.Before = &v
					}
					if c.After != nil {
						v := *c.After
						c.After = &v
					}
					result.Change = &c
					return result, nil
				}
				offset += c.Removed - c.Inserted
			}
		}
		if i == len(histories)-1 {
			result.Offset, result.Ack = offset, h.steps[0].ack
			return result, nil
		}
	}
	return Attribution{}, errors.New("missing history")
}
