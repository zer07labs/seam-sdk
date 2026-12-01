//go:build !unix

package identity

import "io/fs"

// Platform gap: no POSIX owner or mode bits outside unix, so the key-file permission rule does not apply.
func ownerUID(fs.FileInfo) (uint32, bool) { return 0, false }
