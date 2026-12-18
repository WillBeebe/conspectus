package conspectus

import "golang.org/x/sys/unix"

// openat2 rejects bind mounts even when the target has the same device ID.
// Older kernels must fail the capture rather than fall back to openat.
func openEntry(parent int, name string, flags int) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{
		Flags:   uint64(flags),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
}
