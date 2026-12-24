package conspectus

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/WillBeebe/conspectus/internal/faricli"
	"github.com/WillBeebe/conspectus/internal/farijournal"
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
	var derived ed25519.PrivateKey
	keyEq := false
	if len(key) == ed25519.PrivateKeySize {
		derived = ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
		keyEq = derived.Equal(key)
	}
	hasParent, pEvt, pPinOK, pSess, scopesEq := false, "", false, "", false
	if parent != nil {
		hasParent, pEvt, pPinOK, pSess, scopesEq = true, parent.ack.Event, parent.ack.Pin.valid(), parent.binding.Session, slices.Equal(parent.binding.Scopes, b.Scopes)
	}
	chk, err := faricli.TryConspectusObserverStartCheck(int64(len(key)), out == nil, hasParent, pEvt, pPinOK, b.Session, pSess, scopesEq, keyEq)
	if err != nil {
		return nil, Ack{}, err
	}
	if !chk.Ok {
		return nil, Ack{}, errors.New(chk.ErrorMsg)
	}
	if err := b.validate(); err != nil {
		return nil, Ack{}, err
	}
	b.Scopes = slices.Clone(b.Scopes)
	o := &Observer{out: out, root: root, key: derived}
	r := Record{Event: "activate", Binding: &b}
	if parent != nil {
		pin := parent.ack.Pin
		r.Parent = &pin
	}
	ack, err := o.write(ctx, r, parent)
	if err != nil {
		return nil, Ack{}, err
	}
	return o, ack, nil
}

func (o *Observer) close() {
	o.stopped = true
	clear(o.key)
	o.current = nil
	o.files = nil
}

// Observe records checkpoint, complete, cancelled or failed. A terminal event
// or any error permanently closes this observer. Never resume an uncertain log.
func (o *Observer) Observe(ctx context.Context, event string) (Ack, error) {
	res, err := faricli.TryConspectusObserverEventCheck(o.stopped, event, terminal(event))
	if err != nil {
		o.close()
		return Ack{}, errors.New("unexpected observation event")
	}
	if !res.F0 {
		if res.F2 {
			o.close()
		}
		return Ack{}, errors.New(res.F1)
	}
	return o.write(ctx, Record{Event: event}, nil)
}

func (o *Observer) write(ctx context.Context, r Record, parent *History) (ack Ack, err error) {
	o.stopped = true
	defer func() {
		if o.stopped {
			o.close()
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
		r.Changes, err = diffWithErr(o.current, data, o.files, files)
		if err != nil {
			return Ack{}, err
		}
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
	payload, err := encodeRecordJSON(r)
	if err != nil {
		return Ack{}, err
	}
	sig := ed25519.Sign(o.key, append([]byte(signDomain), payload...))
	line, err := encodeEnvelopeJSON(payload, hex.EncodeToString(sig))
	if err != nil {
		return Ack{}, err
	}
	o.size += len(line) + 1
	if pm, perr := faricli.TryConspectusObserverPrepareWrite(int64(len(o.h.steps)), r.Binding != nil, r.Event, terminal(r.Event), int64(len(line)), int64(len(line)+1), int64(o.size-len(line)-1), MaxJournalBytes); perr != nil {
		return Ack{}, perr
	} else if !pm.Ok {
		return Ack{}, errors.New(pm.ErrorMsg)
	}
	if err := ctx.Err(); err != nil {
		return Ack{}, err
	}
	n, err := o.out.Write(append(line, '\n'))
	if err != nil {
		return Ack{}, err
	}
	pm, perr := faricli.TryConspectusObserverPrepareWrite(int64(len(o.h.steps)), r.Binding != nil, r.Event, terminal(r.Event), int64(len(line)), int64(n), int64(o.size-len(line)-1), MaxJournalBytes)
	if perr != nil || !pm.Ok {
		return Ack{}, io.ErrShortWrite
	}
	if err := o.out.Sync(); err != nil {
		return Ack{}, err
	}
	ack = o.h.accept(r, line)
	o.stopped = pm.NextStopped
	if !o.stopped {
		o.current, o.files = data, files
	}
	return ack, nil
}

// CheckParent ties a receiver to a separately verified handoff. Equal signed
// roots cover path, content digest and permission bits of each observed file.
func (h *History) CheckParent(p *History) error {
	if p == nil {
		return errors.New("parent pin, session, scope or workspace view mismatch")
	}
	hasParent, parentPin := toF5Pin(h.parent)
	chk, err := farijournal.TryConspectusCheckParent(
		hasParent, parentPin, h.binding.Session, toF5Scopes(h.binding.Scopes), h.original,
		toF5Ack(p.ack), p.binding.Session, toF5Scopes(p.binding.Scopes), view(p.files),
	)
	if err != nil {
		return err
	}
	if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	return nil
}

// CheckWorkspace compares the current scoped regular files to the final view.
func (h *History) CheckWorkspace(ctx context.Context, root string) error {
	_, files, err := Capture(ctx, root, h.binding.Scopes)
	if err != nil {
		return err
	}
	chk, err := farijournal.TryConspectusCheckWorkspaceCount(int64(len(h.files)), int64(len(files)))
	if err != nil {
		return err
	}
	if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	for start := 0; start < len(files); start += 512 {
		end := min(start+512, len(files))
		chunk := make([]farijournal.WorkspaceCheckItemF5, end-start)
		for i, f := range files[start:end] {
			exp, ok := h.files[f.Path]
			chunk[i] = farijournal.WorkspaceCheckItemF5{HasExpected: ok, Expected: toF5File(exp), Actual: toF5File(f)}
		}
		fchk, ferr := farijournal.TryConspectusCheckWorkspaceChunk(chunk)
		if ferr != nil {
			return ferr
		}
		if !fchk.Ok {
			return errors.New(fchk.ErrorMsg)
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
	if chk, err := farijournal.TryConspectusTraceInitCheck(name, offset, int64(len(histories))); err != nil {
		return Attribution{}, err
	} else if !chk.Ok {
		return Attribution{}, errors.New(chk.ErrorMsg)
	}
	for i, h := range histories {
		if h == nil {
			return Attribution{}, errors.New("unverified history")
		}
		var cHasP bool
		var cPin farijournal.PinF5
		var cSess, cOrig string
		var cScopes []farijournal.ScopeF5
		if i > 0 {
			c := histories[i-1]
			cHasP, cPin = toF5Pin(c.parent)
			cSess, cScopes, cOrig = c.binding.Session, toF5Scopes(c.binding.Scopes), c.original
		}
		if chk, err := farijournal.TryConspectusTraceCheckHistoryLink(i == 0, cHasP, cPin, cSess, cScopes, cOrig, toF5Ack(h.ack), h.binding.Session, toF5Scopes(h.binding.Scopes), view(h.files)); err != nil {
			return Attribution{}, err
		} else if !chk.Ok {
			return Attribution{}, errors.New(chk.ErrorMsg)
		}
	}
	off := offset
	for i, h := range histories {
		f, hasFile := h.files[name]
		if chk, err := farijournal.TryConspectusTraceCheckFileBounds(hasFile, f.Size, off); err != nil {
			return Attribution{}, err
		} else if !chk.Ok {
			return Attribution{}, errors.New(chk.ErrorMsg)
		}
		for j := len(h.steps) - 1; j >= 1; j-- {
			st := h.steps[j]
			for start := 0; start < len(st.changes); start += 512 {
				end := min(start+512, len(st.changes))
				chunk := make([]farijournal.ChangeF5, end-start)
				for k, c := range st.changes[start:end] {
					chunk[k] = toF5Change(c)
				}
				res, serr := farijournal.TryConspectusTraceChangesChunk(name, off, chunk)
				if serr != nil {
					return Attribution{}, serr
				}
				if res.Hit {
					cc := st.changes[start+int(res.HitIdx)]
					return Attribution{Ack: st.ack, Session: h.binding.Session, Agent: h.binding.Agent, Grant: h.binding.Grant, Path: name, Offset: res.Offset, Change: &cc}, nil
				}
				off = res.Offset
			}
		}
		if i == len(histories)-1 {
			ack := h.ack
			if len(h.steps) > 0 {
				ack = h.steps[0].ack
			}
			return Attribution{Ack: ack, Session: h.binding.Session, Agent: h.binding.Agent, Grant: h.binding.Grant, Path: name, Offset: off}, nil
		}
	}
	return Attribution{}, errors.New("missing history")
}
