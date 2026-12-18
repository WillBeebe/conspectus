package conspectus

import "golang.org/x/sys/unix"

// Each name is a single component. Pin it without following links, then
// reject filesystem boundaries before reading content or listing children.
func openEntry(parent int, name string, flags int) (int, error) {
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		return -1, err
	}
	var before, after unix.Statfs_t
	if err = unix.Fstatfs(parent, &before); err == nil {
		err = unix.Fstatfs(fd, &after)
	}
	if err == nil && (before.Fsid != after.Fsid || before.Mntonname != after.Mntonname) {
		err = unix.EXDEV
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
