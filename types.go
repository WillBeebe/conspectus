// Package conspectus records signed observations of a scoped workspace.
package conspectus

type Scope struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Access string `json:"access"`
}

type File struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Change replaces [Offset, Offset+Removed) with Inserted bytes at Offset.
// Before or After is nil for a creation or deletion, respectively.
type Change struct {
	Path     string `json:"path"`
	Before   *File  `json:"before,omitempty"`
	After    *File  `json:"after,omitempty"`
	Offset   int64  `json:"offset"`
	Removed  int64  `json:"removed"`
	Inserted int64  `json:"inserted"`
}

// Binding describes the operator's claim about the actor and the grant.
// A verifier must check grant, lease and reservation against their issuers.
type Binding struct {
	Session     string  `json:"session"`
	Agent       string  `json:"agent"`
	Run         string  `json:"run,omitempty"`
	Node        string  `json:"node,omitempty"`
	Task        string  `json:"task,omitempty"`
	Protocol    string  `json:"protocol,omitempty"`
	Generation  uint64  `json:"generation,omitempty"`
	Grant       string  `json:"grant"`
	Reservation string  `json:"reservation,omitempty"`
	Fence       uint64  `json:"fence,omitempty"`
	Scopes      []Scope `json:"scopes"`
}

type Pin struct {
	Signer string `json:"signer"`
	Head   string `json:"head"`
}

type Ack struct {
	Pin
	Sequence int    `json:"sequence"`
	Event    string `json:"event"`
}

type Record struct {
	Version  int      `json:"version"`
	Signer   string   `json:"signer"`
	Sequence int      `json:"sequence"`
	Previous string   `json:"previous,omitempty"`
	TimeNS   int64    `json:"time_ns"`
	Event    string   `json:"event"`
	Binding  *Binding `json:"binding,omitempty"`
	Parent   *Pin     `json:"parent,omitempty"`
	Files    []File   `json:"files,omitempty"`
	Changes  []Change `json:"changes,omitempty"`
	View     string   `json:"view"`
}

type envelope struct {
	Record    Record `json:"record"`
	Signature string `json:"signature"`
}
