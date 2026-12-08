//go:build windows

package securefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxNTComponentBytes = 65_534

type Root struct {
	fsRoot   *os.Root
	native   windows.Handle
	identity Identity
	path     string
	closed   bool
}

func OpenRoot(rootPath string) (*Root, error) {
	abs, err := filepath.Abs(rootPath)
	if err != nil {
		return nil, ErrInaccessible
	}
	abs = filepath.Clean(abs)
	native, err := openAbsoluteDirectory(abs)
	if err != nil {
		return nil, err
	}
	nativeInfo, err := fileInfo(native)
	if err != nil || !isDirectory(native, nativeInfo) {
		_ = windows.CloseHandle(native)
		return nil, ErrInaccessible
	}
	identity := identityFrom(nativeInfo)
	if !identity.Valid() {
		_ = windows.CloseHandle(native)
		return nil, ErrInaccessible
	}
	fsRoot, err := os.OpenRoot(abs)
	if err != nil {
		_ = windows.CloseHandle(native)
		return nil, ErrInaccessible
	}
	check, err := fsRoot.Open(".")
	if err != nil {
		_ = fsRoot.Close()
		_ = windows.CloseHandle(native)
		return nil, ErrInaccessible
	}
	checkInfo, checkErr := fileInfo(windows.Handle(check.Fd()))
	_ = check.Close()
	if checkErr != nil || !identity.Equal(identityFrom(checkInfo)) {
		_ = fsRoot.Close()
		_ = windows.CloseHandle(native)
		return nil, ErrChanged
	}
	return &Root{fsRoot: fsRoot, native: native, identity: identity, path: abs}, nil
}

func (r *Root) Close() error {
	if r == nil || r.closed {
		return nil
	}
	r.closed = true
	rootErr := r.fsRoot.Close()
	handleErr := windows.CloseHandle(r.native)
	if rootErr != nil {
		return rootErr
	}
	return handleErr
}

// RootIdentity returns the pinned identity of the challenge root.
func (r *Root) RootIdentity() (Identity, error) {
	if r == nil || r.closed {
		return Identity{}, ErrInaccessible
	}
	info, err := fileInfo(r.native)
	if err != nil || !isDirectory(r.native, info) || !identityFrom(info).Equal(r.identity) {
		return Identity{}, ErrChanged
	}
	return r.identity, nil
}

// Metadata opens a regular file relative to the retained root and reads only
// handle metadata. It never reads the file's content.
func (r *Root) Metadata(name string) (Fingerprint, error) {
	if r == nil || r.closed || !ValidateRelativeName(name) {
		return Fingerprint{}, ErrUnsafePath
	}
	parts := strings.Split(name, "/")
	parent := r.native
	opened := make([]windows.Handle, 0, len(parts)-1)
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(opened[i])
		}
	}()
	for _, component := range parts[:len(parts)-1] {
		h, err := ntOpen(component, parent, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
		if err != nil {
			return Fingerprint{}, ErrInaccessible
		}
		opened = append(opened, h)
		info, err := fileInfo(h)
		if err != nil || !isDirectory(h, info) {
			if err == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return Fingerprint{}, ErrReparsePoint
			}
			return Fingerprint{}, ErrChanged
		}
		parent = h
	}
	h, err := ntOpen(parts[len(parts)-1], parent, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, windows.FILE_SHARE_READ,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
	if err != nil {
		return Fingerprint{}, ErrInaccessible
	}
	defer windows.CloseHandle(h)
	info, err := fileInfo(h)
	if err != nil || !isRegular(h, info) {
		if err == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return Fingerprint{}, ErrReparsePoint
		}
		return Fingerprint{}, ErrChanged
	}
	id := identityFrom(info)
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if !id.Valid() || !id.SingleLink() {
		return Fingerprint{}, ErrChanged
	}
	return Fingerprint{identity: id, size: size, writeTime: uint64(info.LastWriteTime.HighDateTime)<<32 | uint64(info.LastWriteTime.LowDateTime)}, nil
}

func (r *Root) ReadDir(name string, remaining uint64) ([]DirEntry, error) {
	if r == nil || r.closed || !validDirName(name) {
		return nil, ErrUnsafePath
	}
	dir, err := r.openVerifiedDirectory(name)
	if err != nil {
		return nil, err
	}
	entries, readErr := readBoundedDirectory(dir, name, remaining)
	closeErr := dir.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, ErrInaccessible
	}
	return entries, nil
}

// openVerifiedDirectory opens each component relative to a retained native
// directory handle. The returned os.File wraps the exact verified handle that
// the caller enumerates; no second path-based open occurs after verification.
func (r *Root) openVerifiedDirectory(name string) (*os.File, error) {
	if r == nil || r.closed || !validDirName(name) {
		return nil, ErrUnsafePath
	}
	if name == "." || name == "" {
		info, err := fileInfo(r.native)
		if err != nil || !isDirectory(r.native, info) || !identityFrom(info).Equal(r.identity) {
			return nil, ErrChanged
		}
		var duplicate windows.Handle
		process := windows.CurrentProcess()
		if err := windows.DuplicateHandle(process, r.native, process, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, ErrInaccessible
		}
		file := os.NewFile(uintptr(duplicate), "ctfproof-verified-directory")
		if file == nil {
			_ = windows.CloseHandle(duplicate)
			return nil, ErrInaccessible
		}
		return file, nil
	}
	parent := r.native
	var final windows.Handle = windows.InvalidHandle
	for _, component := range strings.Split(name, "/") {
		handle, err := ntOpen(component, parent,
			windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
		if err != nil {
			if final != windows.InvalidHandle {
				_ = windows.CloseHandle(final)
			}
			return nil, ErrInaccessible
		}
		if final != windows.InvalidHandle {
			_ = windows.CloseHandle(final)
		}
		info, infoErr := fileInfo(handle)
		if infoErr != nil {
			_ = windows.CloseHandle(handle)
			return nil, ErrInaccessible
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(handle)
			return nil, ErrReparsePoint
		}
		if !isDirectory(handle, info) {
			_ = windows.CloseHandle(handle)
			return nil, ErrChanged
		}
		final = handle
		parent = handle
	}
	file := os.NewFile(uintptr(final), "ctfproof-verified-directory")
	if file == nil {
		_ = windows.CloseHandle(final)
		return nil, ErrInaccessible
	}
	return file, nil
}

func readBoundedDirectory(dir *os.File, name string, remaining uint64) ([]DirEntry, error) {
	maxInt := int(^uint(0) >> 1)
	if dir == nil || remaining >= uint64(maxInt) {
		return nil, ErrUnsafePath
	}
	readLimit := int(remaining) + 1
	raw := make([]os.DirEntry, 0, readLimit)
	for len(raw) < readLimit {
		batch, err := dir.ReadDir(readLimit - len(raw))
		raw = append(raw, batch...)
		if uint64(len(raw)) > remaining {
			return nil, ErrEntryBudgetExceeded
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrInaccessible
		}
		if len(batch) == 0 {
			return nil, ErrInaccessible
		}
	}
	parent := ""
	if name != "." && name != "" {
		parent = filepath.ToSlash(name)
	}
	out := make([]DirEntry, 0, len(raw))
	for _, entry := range raw {
		rel := entry.Name()
		if parent != "" {
			rel = parent + "/" + rel
		}
		out = append(out, DirEntry{name: rel})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

func (r *Root) Classify(name string) (EntryKind, error) {
	if r == nil || r.closed || !ValidateRelativeName(name) {
		return EntryOther, ErrUnsafePath
	}
	info, err := r.fsRoot.Lstat(filepath.FromSlash(name))
	if err != nil {
		return EntryOther, ErrInaccessible
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return EntryReparse, nil
	}
	if info.IsDir() {
		return EntryDirectory, nil
	}
	if info.Mode().IsRegular() {
		return EntryRegular, nil
	}
	return EntryOther, nil
}

func (r *Root) CheckDirectory(name string) error {
	dir, err := r.openVerifiedDirectory(name)
	if err != nil {
		return err
	}
	if err := dir.Close(); err != nil {
		return ErrInaccessible
	}
	return nil
}

func (r *Root) Capture(name string, maxBytes uint64) (captured CapturedFile, captureErr error) {
	if r == nil || r.closed || !ValidateRelativeName(name) || maxBytes > uint64(^uint64(0)>>1) {
		return CapturedFile{}, ErrUnsafePath
	}
	parts := strings.Split(name, "/")
	parent := r.native
	opened := make([]windows.Handle, 0, len(parts)-1)
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(opened[i])
		}
	}()
	for _, component := range parts[:len(parts)-1] {
		handle, err := ntOpen(component, parent,
			windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
		if err != nil {
			return CapturedFile{}, ErrInaccessible
		}
		opened = append(opened, handle)
		info, infoErr := fileInfo(handle)
		if infoErr != nil || !isDirectory(handle, info) {
			if infoErr == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return CapturedFile{}, ErrReparsePoint
			}
			return CapturedFile{}, ErrChanged
		}
		parent = handle
	}
	return captureLeaf(parent, parts[len(parts)-1], name, maxBytes)
}

func captureLeaf(parent windows.Handle, leaf, name string, maxBytes uint64) (captured CapturedFile, captureErr error) {
	handle, err := ntOpen(leaf, parent,
		windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
	if err != nil {
		return CapturedFile{}, ErrInaccessible
	}
	file := os.NewFile(uintptr(handle), "ctfproof-captured-source")
	if file == nil {
		_ = windows.CloseHandle(handle)
		return CapturedFile{}, ErrInaccessible
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && captureErr == nil {
			captured = CapturedFile{}
			captureErr = ErrInaccessible
		}
	}()
	before, err := fileInfo(handle)
	if err != nil || !isRegular(handle, before) {
		if err == nil && before.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return CapturedFile{}, ErrReparsePoint
		}
		return CapturedFile{}, ErrChanged
	}
	identity := identityFrom(before)
	if !identity.Valid() {
		return CapturedFile{}, ErrChanged
	}
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() < 0 {
		return CapturedFile{}, ErrChanged
	}
	if uint64(stat.Size()) > maxBytes {
		return CapturedFile{}, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil {
		return CapturedFile{}, ErrInaccessible
	}
	if uint64(len(data)) > maxBytes || uint64(len(data)) != uint64(stat.Size()) {
		return CapturedFile{}, ErrChanged
	}
	after, err := fileInfo(handle)
	if err != nil || !isRegular(handle, after) || !identity.Equal(identityFrom(after)) {
		return CapturedFile{}, ErrChanged
	}
	if !identity.SingleLink() {
		return CapturedFile{}, ErrChanged
	}
	return newCapturedFile(name, data, identity, Fingerprint{identity: identity, size: uint64(len(data)), writeTime: uint64(after.LastWriteTime.HighDateTime)<<32 | uint64(after.LastWriteTime.LowDateTime)}), nil
}

func openAbsoluteDirectory(path string) (windows.Handle, error) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' || strings.HasPrefix(path, `\\`) {
		return windows.InvalidHandle, ErrUnsafePath
	}
	drive, err := windows.UTF16FromString(volume + `\`)
	if err != nil {
		return windows.InvalidHandle, ErrUnsafePath
	}
	driveType := windows.GetDriveType(&drive[0])
	runtime.KeepAlive(drive)
	if driveType != windows.DRIVE_FIXED && driveType != windows.DRIVE_REMOVABLE && driveType != windows.DRIVE_CDROM && driveType != windows.DRIVE_RAMDISK {
		return windows.InvalidHandle, ErrUnsupportedPlatform
	}
	root, err := ntOpen(`\??\`+volume+`\`, 0,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
	if err != nil {
		return windows.InvalidHandle, ErrInaccessible
	}
	current := root
	remainder := strings.Trim(path[len(volume):], `\`)
	if remainder == "" {
		return root, nil
	}
	for _, component := range strings.Split(remainder, `\`) {
		if !validAbsoluteComponent(component) {
			_ = windows.CloseHandle(current)
			return windows.InvalidHandle, ErrUnsafePath
		}
		next, openErr := ntOpen(component, current,
			windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT)
		if current != root {
			_ = windows.CloseHandle(current)
		}
		if openErr != nil {
			_ = windows.CloseHandle(root)
			return windows.InvalidHandle, ErrInaccessible
		}
		info, infoErr := fileInfo(next)
		if infoErr != nil || !isDirectory(next, info) {
			_ = windows.CloseHandle(next)
			if current != root {
				_ = windows.CloseHandle(root)
			}
			if infoErr == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return windows.InvalidHandle, ErrReparsePoint
			}
			return windows.InvalidHandle, ErrChanged
		}
		current = next
	}
	if current != root {
		_ = windows.CloseHandle(root)
	}
	return current, nil
}

func ntOpen(name string, parent windows.Handle, access, share, options uint32) (windows.Handle, error) {
	units, err := windows.UTF16FromString(name)
	if err != nil || len(units) < 2 || (len(units)-1)*2 > maxNTComponentBytes {
		return windows.InvalidHandle, ErrUnsafePath
	}
	length := uint16((len(units) - 1) * 2)
	objectName := windows.NTUnicodeString{Length: length, MaximumLength: length + 2, Buffer: &units[0]}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    &objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var ioStatus windows.IO_STATUS_BLOCK
	handle := windows.InvalidHandle
	err = windows.NtCreateFile(&handle, access, &attributes, &ioStatus, nil, windows.FILE_ATTRIBUTE_NORMAL, share, windows.FILE_OPEN, options, 0, 0)
	runtime.KeepAlive(units)
	runtime.KeepAlive(objectName)
	runtime.KeepAlive(attributes)
	runtime.KeepAlive(ioStatus)
	if err != nil {
		if handle != windows.InvalidHandle && handle != 0 {
			_ = windows.CloseHandle(handle)
		}
		return windows.InvalidHandle, err
	}
	if handle == windows.InvalidHandle || handle == 0 {
		return windows.InvalidHandle, errors.New("native open returned no handle")
	}
	return handle, nil
}

func fileInfo(handle windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return info, err
	}
	return info, nil
}

func identityFrom(info windows.ByHandleFileInformation) Identity {
	return Identity{
		volume: info.VolumeSerialNumber,
		index:  uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
		links:  info.NumberOfLinks,
	}
}

func isDisk(handle windows.Handle) bool {
	typeValue, err := windows.GetFileType(handle)
	return err == nil && typeValue == windows.FILE_TYPE_DISK
}

func isDirectory(handle windows.Handle, info windows.ByHandleFileInformation) bool {
	return isDisk(handle) && info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func isRegular(handle windows.Handle, info windows.ByHandleFileInformation) bool {
	return isDisk(handle) && info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE|windows.FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

func validDirName(name string) bool {
	return name == "" || name == "." || ValidateRelativeName(name)
}

func validAbsoluteComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/:\\`) &&
		!strings.HasSuffix(name, ".") && !strings.HasSuffix(name, " ")
}
