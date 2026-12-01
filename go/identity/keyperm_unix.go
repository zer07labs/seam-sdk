//go:build unix

package identity

import (
	"io/fs"
	"syscall"
)

// ownerUID reports the file's owning uid, for the key-file permission rule (security-q1 P4).
func ownerUID(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
