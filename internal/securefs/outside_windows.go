//go:build windows

package securefs

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// ReadOutsideFile captures an explicitly supplied file after checking every
// physical ancestor against the retained challenge root handle's identity.
func (r *Root) ReadOutsideFile(name string, maxBytes uint64) ([]byte, error) {
	if r == nil || r.closed || name == "" || maxBytes >= uint64(1<<63-1) {
		return nil, ErrUnsafePath
	}
	abs, err := filepath.Abs(name)
	if err != nil || !utf8.ValidString(abs) || len(abs) > 1024 || strings.HasSuffix(name, "/") || strings.HasSuffix(name, `\`) {
		return nil, ErrUnsafePath
	}
	volume := filepath.VolumeName(abs)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(abs) {
		return nil, ErrUnsafePath
	}
	// Also reject lexical descendants if the challenge root was renamed.
	rel, err := filepath.Rel(r.path, abs)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, `..\`) {
		return nil, ErrUnsafePath
	}
	parts := strings.Split(abs[len(volume)+1:], `\`)
	for _, part := range parts {
		if !ValidateRelativeName(part) || strings.ContainsAny(part, `*?<>|"/`) || strings.ContainsFunc(part, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
		}) {
			return nil, ErrUnsafePath
		}
	}
	parent, err := openAbsoluteDirectory(volume + `\`)
	if err != nil {
		return nil, ErrInaccessible
	}
	handles := []windows.Handle{parent}
	defer func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}()
	if !physicalVolumeRoot(parent) {
		return nil, ErrUnsafePath
	}
	for i := range parts {
		info, err := fileInfo(parent)
		if err != nil || !isDirectory(parent, info) {
			return nil, ErrUnsafePath
		}
		id := identityFrom(info)
		if !id.Valid() || (id.volume == r.identity.volume && id.index == r.identity.index) {
			return nil, ErrUnsafePath
		}
		if i == len(parts)-1 {
			break
		}
		// Hold every ancestor without delete sharing until the read is complete.
		parent, err = ntOpen(parts[i], parent,
			windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
		if err != nil {
			return nil, ErrInaccessible
		}
		handles = append(handles, parent)
	}
	item, err := captureLeaf(parent, parts[len(parts)-1], "owner-policy", maxBytes)
	if err != nil {
		return nil, err
	}
	return item.Bytes(), nil
}

// A substituted drive can start in the middle of a tree and omit the
// challenge root from the ancestor walk. Require an actual volume root.
func physicalVolumeRoot(handle windows.Handle) bool {
	const volumeNameGUID = 1 // VOLUME_NAME_GUID, with FILE_NAME_NORMALIZED (0).
	var buffer [1024]uint16
	n, err := windows.GetFinalPathNameByHandle(handle, &buffer[0], uint32(len(buffer)), volumeNameGUID)
	if err != nil || n == 0 || n >= uint32(len(buffer)) {
		return false
	}
	name, ok := strings.CutPrefix(windows.UTF16ToString(buffer[:n]), `\\?\Volume{`)
	return ok && len(name) == 38 && strings.HasSuffix(name, `}\`) && !strings.Contains(name[:36], `\`)
}
