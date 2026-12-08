//go:build windows

package securefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxOutsideNewFileBytes = 16 << 20

// WriteOutsideNewFile creates a new owner-only file outside the challenge
// root. The restrictive DACL is supplied as part of the native create call;
// an existing destination is never overwritten.
func (r *Root) WriteOutsideNewFile(name string, data []byte) error {
	if r == nil || r.closed || len(data) > maxOutsideNewFileBytes || name == "" {
		return ErrUnsafePath
	}
	abs, err := filepath.Abs(name)
	if err != nil || !utf8.ValidString(abs) || len(abs) > 1024 {
		return ErrUnsafePath
	}
	volume := filepath.VolumeName(abs)
	if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(abs) {
		return ErrUnsafePath
	}
	parts := strings.Split(strings.Trim(abs[len(volume)+1:], `\`), `\`)
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return ErrUnsafePath
	}
	for _, part := range parts {
		if !ValidateRelativeName(part) || strings.ContainsAny(part, `*?<>|"/`) || strings.ContainsFunc(part, func(ch rune) bool { return unicode.IsControl(ch) || unicode.Is(unicode.Bidi_Control, ch) }) {
			return ErrUnsafePath
		}
	}
	rel, err := filepath.Rel(r.path, abs)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, `..\`) {
		return ErrUnsafePath
	}
	parent, err := openAbsoluteDirectory(volume + `\`)
	if err != nil {
		return ErrInaccessible
	}
	handles := []windows.Handle{parent}
	defer func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}()
	if !physicalVolumeRoot(parent) {
		return ErrUnsafePath
	}
	if len(parts) > 1 {
		for _, component := range parts[:len(parts)-1] {
			info, e := fileInfo(parent)
			if e != nil {
				return ErrInaccessible
			}
			id := identityFrom(info)
			if !isDirectory(parent, info) || (id.volume == r.identity.volume && id.index == r.identity.index) {
				return ErrUnsafePath
			}
			next, e := ntOpen(component, parent, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
			if e != nil {
				return ErrInaccessible
			}
			parent = next
			handles = append(handles, next)
		}
	}
	info, err := fileInfo(parent)
	if err != nil || !isDirectory(parent, info) {
		return ErrUnsafePath
	}
	id := identityFrom(info)
	if id.volume == r.identity.volume && id.index == r.identity.index {
		return ErrUnsafePath
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return ErrInaccessible
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil || system == nil {
		return ErrInaccessible
	}
	sddl := "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return ErrInaccessible
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd, InheritHandle: 0}
	h, err := createNewFile(parts[len(parts)-1], parent, &sa)
	if err != nil {
		return ErrInaccessible
	}
	if !privateOutputACLMatches(h, user.User.Sid, system) {
		markDeleteByHandle(h)
		_ = windows.CloseHandle(h)
		return ErrInaccessible
	}
	file := os.NewFile(uintptr(h), "ctfproof-private-output")
	if file == nil {
		_ = windows.CloseHandle(h)
		return ErrInaccessible
	}
	writeErr := writeHandleAll(h, data)
	if writeErr == nil {
		writeErr = windows.FlushFileBuffers(h)
	}
	if writeErr != nil {
		markDeleteByHandle(h)
		_ = file.Close()
		return ErrInaccessible
	}
	if err := file.Close(); err != nil {
		return ErrInaccessible
	}
	return nil
}

func writeHandleAll(h windows.Handle, data []byte) error {
	for len(data) > 0 {
		var n uint32
		if err := windows.WriteFile(h, data, &n, nil); err != nil {
			return err
		}
		if n == 0 {
			return errors.New("zero length write")
		}
		data = data[n:]
	}
	return nil
}

func createNewFile(name string, parent windows.Handle, sa *windows.SecurityAttributes) (windows.Handle, error) {
	units, err := windows.UTF16FromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	length := uint16((len(units) - 1) * 2)
	objectName := windows.NTUnicodeString{Length: length, MaximumLength: length + 2, Buffer: &units[0]}
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: parent, ObjectName: &objectName, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sa.SecurityDescriptor}
	var status windows.IO_STATUS_BLOCK
	var handle windows.Handle
	err = windows.NtCreateFile(&handle, windows.FILE_WRITE_DATA|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.DELETE|windows.SYNCHRONIZE, &attributes, &status, nil,
		windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_CREATE, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	runtime.KeepAlive(units)
	runtime.KeepAlive(objectName)
	runtime.KeepAlive(attributes)
	runtime.KeepAlive(status)
	runtime.KeepAlive(sa)
	return handle, err
}

func privateOutputACLMatches(handle windows.Handle, userSID, systemSID *windows.SID) bool {
	if handle == windows.InvalidHandle || userSID == nil || systemSID == nil {
		return false
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PRESENT == 0 || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	acl, defaulted, err := sd.DACL()
	if err != nil || defaulted || acl == nil || acl.AceCount != 2 {
		return false
	}
	foundUser, foundSystem := false, false
	const expectedFileAllAccess windows.ACCESS_MASK = 0x001F01FF
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags != 0 || ace.Mask != expectedFileAllAccess {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(userSID) {
			if foundUser {
				return false
			}
			foundUser = true
		} else if sid.Equals(systemSID) {
			if foundSystem {
				return false
			}
			foundSystem = true
		} else {
			return false
		}
	}
	return foundUser && foundSystem
}

func markDeleteByHandle(handle windows.Handle) {
	var disposition byte = 1
	_ = windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, &disposition, 1)
}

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
