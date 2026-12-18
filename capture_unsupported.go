//go:build !linux && !darwin

package conspectus

import (
	"context"
	"errors"
)

// Capture requires the descriptor-relative traversal checks on Linux or macOS.
func Capture(context.Context, string, []Scope) (map[string][]byte, []File, error) {
	return nil, nil, errors.New("workspace capture requires Linux or macOS")
}
