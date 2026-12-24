package conspectus

import (
	"slices"
	"strings"

	"github.com/WillBeebe/conspectus/internal/farijournal"
)

func f5ScopeMap(scopes []Scope) farijournal.F5Map[string, farijournal.ScopeF5] {
	entries := make([]farijournal.F5MapEntry[string, farijournal.ScopeF5], len(scopes))
	for i, s := range scopes {
		entries[i] = farijournal.F5MapEntry[string, farijournal.ScopeF5]{
			Key: s.Path,
			Val: farijournal.ScopeF5{Kind: s.Kind, Path: s.Path, Access: s.Access},
		}
	}
	slices.SortFunc(entries, func(a, b farijournal.F5MapEntry[string, farijournal.ScopeF5]) int {
		return strings.Compare(a.Key, b.Key)
	})
	return farijournal.F5Map[string, farijournal.ScopeF5]{Entries: entries}
}

func toF5Scopes(scopes []Scope) []farijournal.ScopeF5 {
	out := make([]farijournal.ScopeF5, len(scopes))
	for i, s := range scopes {
		out[i] = farijournal.ScopeF5{Kind: s.Kind, Path: s.Path, Access: s.Access}
	}
	return out
}

func toF5File(f File) farijournal.FileF5 {
	return farijournal.FileF5{Path: f.Path, Mode: uint32(f.Mode), Size: f.Size, Sha256: f.SHA256}
}

func fromF5File(f farijournal.FileF5) File {
	return File{Path: f.Path, Mode: f.Mode, Size: f.Size, SHA256: f.Sha256}
}

func toF5Change(c Change) farijournal.ChangeF5 {
	fc := farijournal.ChangeF5{Path: c.Path, Offset: c.Offset, Removed: c.Removed, Inserted: c.Inserted}
	if c.Before != nil {
		fc.HasBefore = true
		fc.Before = toF5File(*c.Before)
	}
	if c.After != nil {
		fc.HasAfter = true
		fc.After = toF5File(*c.After)
	}
	return fc
}

func fromF5Change(c farijournal.ChangeF5) Change {
	out := Change{Path: c.Path, Offset: c.Offset, Removed: c.Removed, Inserted: c.Inserted}
	if c.HasBefore {
		v := fromF5File(c.Before)
		out.Before = &v
	}
	if c.HasAfter {
		v := fromF5File(c.After)
		out.After = &v
	}
	return out
}

func toF5Binding(b Binding) farijournal.BindingF5 {
	return farijournal.BindingF5{
		Session: b.Session, Agent: b.Agent, RunId: b.Run, Node: b.Node,
		Task: b.Task, Protocol: b.Protocol, Generation: b.Generation,
		Grant: b.Grant, Reservation: b.Reservation, Fence: b.Fence,
		Scopes: toF5Scopes(b.Scopes),
	}
}

func toF5Pin(p *Pin) (bool, farijournal.PinF5) {
	if p == nil {
		return false, farijournal.PinF5{}
	}
	return true, farijournal.PinF5{Signer: p.Signer, Head: p.Head}
}

func toF5Ack(a Ack) farijournal.AckF5 {
	return farijournal.AckF5{Signer: a.Signer, Head: a.Head, Sequence: int64(a.Sequence), Event: a.Event}
}
