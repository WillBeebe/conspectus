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
	"slices"
	"strings"

	"github.com/WillBeebe/conspectus/internal/faricli"
	"github.com/WillBeebe/conspectus/internal/farijournal"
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
	ok, err := farijournal.TryConspectusCanonicalHex(s, int64(n))
	return err == nil && ok
}

func (p Pin) valid() bool {
	ok, err := farijournal.TryConspectusValidPin(p.Signer, p.Head)
	return err == nil && ok
}

func (b Binding) validate() error {
	chk, err := farijournal.TryConspectusValidateBinding(toF5Binding(b), b.Scopes == nil)
	if err != nil {
		return err
	}
	if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	return nil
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

func encodeRecordJSON(r Record) ([]byte, error) {
	var b bytes.Buffer
	var err error
	emit := func(s string, e error) {
		if err == nil {
			if e != nil {
				err = e
			} else {
				b.WriteString(s)
			}
		}
	}
	emit(farijournal.TryConspectusEncodeRecordHeadJson(int64(r.Version), r.Signer, int64(r.Sequence), r.Previous, r.TimeNS, r.Event))
	if r.Binding != nil {
		emit(`,"binding":`, nil)
		emit(farijournal.TryConspectusEncodeBindingPrefixJson(toF5Binding(*r.Binding), r.Binding.Scopes == nil))
		if r.Binding.Scopes != nil {
			for i, s := range r.Binding.Scopes {
				if i > 0 {
					emit(",", nil)
				}
				emit(farijournal.TryConspectusEncodeScopeJson(farijournal.ScopeF5{Kind: s.Kind, Path: s.Path, Access: s.Access}))
			}
			emit("]}", nil)
		}
	}
	if r.Parent != nil {
		emit(`,"parent":`, nil)
		emit(farijournal.TryConspectusEncodePinJson(farijournal.PinF5{Signer: r.Parent.Signer, Head: r.Parent.Head}))
	}
	if len(r.Files) > 0 {
		emit(`,"files":[`, nil)
		for i, f := range r.Files {
			if i > 0 {
				emit(",", nil)
			}
			emit(farijournal.TryConspectusEncodeViewFileJson(toF5File(f)))
		}
		emit("]", nil)
	}
	if len(r.Changes) > 0 {
		emit(`,"changes":[`, nil)
		for i, c := range r.Changes {
			if i > 0 {
				emit(",", nil)
			}
			cp, cerr := farijournal.TryConspectusEncodeChangeParts(c.Path, c.Before != nil, c.After != nil, c.Offset, c.Removed, c.Inserted)
			emit(cp.Prefix, cerr)
			if c.Before != nil {
				emit(farijournal.TryConspectusEncodeViewFileJson(toF5File(*c.Before)))
			}
			emit(cp.Mid, nil)
			if c.After != nil {
				emit(farijournal.TryConspectusEncodeViewFileJson(toF5File(*c.After)))
			}
			emit(cp.Tail, nil)
		}
		emit("]", nil)
	}
	emit(farijournal.TryConspectusEncodeRecordTailJson(r.View))
	return b.Bytes(), err
}

func encodeEnvelopeJSON(payload []byte, sigHex string) ([]byte, error) {
	tail, err := farijournal.TryConspectusEncodeEnvelopeTailJson(sigHex)
	if err != nil {
		return nil, err
	}
	return append(append(append([]byte(`{"record":`), payload...), tail...), []byte{}...), nil
}

func view(files map[string]File) string {
	h := sha256.New()
	h.Write([]byte(viewDomain))
	h.Write([]byte("["))
	for i, key := range slices.Sorted(maps.Keys(files)) {
		if i > 0 {
			h.Write([]byte(","))
		}
		enc, err := farijournal.TryConspectusEncodeViewFileJson(toF5File(files[key]))
		if err != nil {
			panic(err)
		}
		h.Write([]byte(enc))
	}
	h.Write([]byte("]"))
	return hex.EncodeToString(h.Sum(nil))
}

func validFile(f File) bool {
	ok, err := farijournal.TryConspectusValidFile(toF5File(f), fileDigest(nil))
	return err == nil && ok
}

func terminal(event string) bool {
	ok, err := farijournal.TryConspectusTerminalEvent(event)
	return err == nil && ok
}

// advance consumes one record in an isolated state. A validation error
// invalidates the entire reader/writer, even if an earlier prefix was valid.
func (h *History) advance(r Record) error {
	var lastNS int64
	if len(h.steps) > 0 {
		lastNS = h.steps[len(h.steps)-1].timeNS
	}
	rHasBind, isNilScopes, bF5 := false, false, farijournal.BindingF5{}
	if r.Binding != nil {
		rHasBind = true
		isNilScopes = r.Binding.Scopes == nil
		bF5 = toF5Binding(*r.Binding)
	}
	rHasParent, rParent := toF5Pin(r.Parent)
	if chk, err := farijournal.TryConspectusAdvanceHeader(
		farijournal.RecordHeaderInF5{
			Version: int64(r.Version), Signer: r.Signer, Sequence: int64(r.Sequence),
			Previous: r.Previous, TimeNs: r.TimeNS, Event: r.Event,
			HasBinding: rHasBind, Binding: bF5, IsNilScopes: isNilScopes,
			HasParent: rHasParent, Parent: rParent,
			FilesCount: int64(len(r.Files)), ChangesCount: int64(len(r.Changes)),
		},
		farijournal.HistoryHeaderInF5{Ack: toF5Ack(h.ack), StepsCount: int64(len(h.steps)), LastTimeNs: lastNS},
	); err != nil {
		return err
	} else if !chk.Ok {
		return errors.New(chk.ErrorMsg)
	}
	scopes, nextFiles := h.binding.Scopes, maps.Clone(h.files)
	if r.Sequence == 1 {
		scopes, nextFiles = r.Binding.Scopes, make(map[string]File, len(r.Files))
	} else if nextFiles == nil {
		nextFiles = make(map[string]File)
	}
	scopeMap, emptyDig := f5ScopeMap(scopes), fileDigest(nil)
	hasPrev, prevPath := false, ""
	for start := 0; start < len(r.Files); start += 512 {
		end := min(start+512, len(r.Files))
		chunk := make([]farijournal.FileF5, end-start)
		for i, f := range r.Files[start:end] {
			chunk[i], nextFiles[f.Path] = toF5File(f), f
		}
		out, ferr := farijournal.TryConspectusAdvanceFilesChunk(chunk, hasPrev, prevPath, scopeMap, emptyDig)
		if ferr != nil {
			return ferr
		} else if !out.Ok {
			return errors.New(out.ErrorMsg)
		}
		hasPrev, prevPath = true, out.LastPath
	}
	prevPath = ""
	checkAncestors := r.Sequence == 1
	for i, c := range r.Changes {
		oldFile, hasOld := nextFiles[c.Path]
		step, cerr := farijournal.TryConspectusApplyChangeStep(toF5Change(c), i > 0, prevPath, hasOld, toF5File(oldFile), scopeMap, emptyDig)
		if cerr != nil {
			return cerr
		} else if !step.Ok {
			return errors.New(step.ErrorMsg)
		}
		prevPath = c.Path
		if step.DeleteFile {
			delete(nextFiles, c.Path)
		} else {
			if !hasOld {
				checkAncestors = true
			}
			nextFiles[c.Path] = fromF5File(step.NextFile)
		}
	}
	limAcc := farijournal.WorkspaceLimAccF5{Ok: true}
	var limBatch []farijournal.WorkspaceLimItemF5
	flushLim := func() error {
		if len(limBatch) == 0 {
			return nil
		}
		var lerr error
		limAcc, lerr = farijournal.TryConspectusCheckWorkspaceLimitsChunk(limAcc, limBatch)
		limBatch = limBatch[:0]
		if lerr != nil {
			return lerr
		} else if !limAcc.Ok {
			return errors.New(limAcc.ErrorMsg)
		}
		return nil
	}
	for p, f := range nextFiles {
		parentIsFile := false
		if checkAncestors && strings.Contains(p, "/") {
			ancs, aerr := farijournal.TryConspectusPathAncestors(p)
			if aerr != nil {
				return aerr
			}
			for _, anc := range ancs {
				if _, exists := nextFiles[anc]; exists {
					parentIsFile = true
					break
				}
			}
		}
		limBatch = append(limBatch, farijournal.WorkspaceLimItemF5{FileSize: f.Size, PathLen: int64(len(p)), ParentIsFile: parentIsFile})
		if len(limBatch) == 512 {
			if err := flushLim(); err != nil {
				return err
			}
		}
	}
	if err := flushLim(); err != nil {
		return err
	}
	if r.Sequence == 1 {
		b := *r.Binding
		b.Scopes = slices.Clone(b.Scopes)
		h.binding = b
		h.parent = r.Parent
	}
	h.files = nextFiles
	if r.Sequence == 1 {
		h.original = view(h.files)
	}
	return nil
}

func (h *History) accept(r Record, line []byte) Ack {
	head := digest(headDomain, line)
	_, pp := toF5Pin(h.parent)
	meta, err := farijournal.TryConspectusObserverPrepareRecordMeta(h.parent != nil, pp, int64(len(h.steps)), h.ack.Head, r.Signer, r.TimeNS, r.Binding != nil, r.Event, head)
	if err != nil || !meta.Ok {
		panic("conspectus: prepare record meta failed")
	}
	h.ack = Ack{Pin: Pin{Signer: meta.NextAck.Signer, Head: meta.NextAck.Head}, Sequence: int(meta.NextAck.Sequence), Event: meta.NextAck.Event}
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
		if lb, lberr := faricli.TryConspectusVerifyLineBounds(int64(size), MaxJournalBytes, err == io.EOF, int64(len(line))); lberr != nil {
			return nil, lberr
		} else if !lb.Ok {
			return nil, errors.New(lb.ErrorMsg)
		} else if lb.ErrorMsg == "eof" {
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
		payload, perr := encodeRecordJSON(env.Record)
		var canonical []byte
		if perr == nil {
			canonical, perr = encodeEnvelopeJSON(payload, env.Signature)
		}
		if perr != nil {
			return nil, errors.New("unexpected signer or noncanonical record")
		}
		if chk, cerr := faricli.TryConspectusVerifyEnvelopeHeader(bytes.Equal(canonical, line), canonicalHex(env.Signature, ed25519.SignatureSize), env.Record.Signer, pin.Signer); cerr != nil {
			return nil, cerr
		} else if !chk.Ok {
			return nil, errors.New(chk.ErrorMsg)
		}
		sig, _ := hex.DecodeString(env.Signature)
		if !ed25519.Verify(pub, append([]byte(signDomain), payload...), sig) {
			return nil, errors.New("signature mismatch")
		}
		if err := h.advance(env.Record); err != nil {
			return nil, err
		}
		if chk, cerr := farijournal.TryConspectusCheckEnvelopeRecordLayout(bytes.Equal(canonical, line), env.Signature, env.Record.Signer, pin.Signer, env.Record.View, view(h.files)); cerr != nil {
			return nil, cerr
		} else if !chk.Ok {
			return nil, errors.New(chk.ErrorMsg)
		}
		h.accept(env.Record, line)
	}
	if chk, cerr := faricli.TryConspectusVerifyFinalState(h.ack.Event, terminal(h.ack.Event), h.ack.Signer, h.ack.Head, pin.Signer, pin.Head); cerr != nil {
		return nil, cerr
	} else if !chk.Ok {
		return nil, errors.New(chk.ErrorMsg)
	}
	return h, nil
}
