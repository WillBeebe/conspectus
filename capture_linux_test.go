package conspectus

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// Exercise the mount boundary without privilege, unshare or a test mount.
func TestCaptureLinuxRefusesMountCrossing(t *testing.T) {
	var root, proc unix.Stat_t
	if unix.Stat("/", &root) != nil || unix.Stat("/proc", &proc) != nil || root.Dev == proc.Dev {
		t.Skip("requires a separate proc filesystem")
	}
	parent, err := unix.Open("/", captureFlags|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parent)
	fd, err := openEntry(parent, "proc", captureFlags|unix.O_DIRECTORY)
	if err == nil {
		unix.Close(fd)
	}
	if !errors.Is(err, unix.EXDEV) {
		t.Fatalf("mount crossing error = %v, expected EXDEV", err)
	}
}
