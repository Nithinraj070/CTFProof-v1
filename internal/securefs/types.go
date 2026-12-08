// Package securefs is the only production package that opens challenge paths.
package securefs

import (
	"crypto/sha256"
	"errors"
	"strings"
)

var (
	ErrUnsupportedPlatform = errors.New("secure capture is unsupported on this platform")
	ErrUnsafePath          = errors.New("unsafe source path")
	ErrReparsePoint        = errors.New("reparse point is not supported")
	ErrInaccessible        = errors.New("source could not be opened or read")
	ErrChanged             = errors.New("source identity or size changed during capture")
	ErrTooLarge            = errors.New("source exceeds the trusted byte limit")
	ErrEntryBudgetExceeded = errors.New("directory exceeds the remaining entry budget")
)

type EntryKind uint8

const (
	EntryOther EntryKind = iota
	EntryRegular
	EntryDirectory
	EntryReparse
)

type DirEntry struct {
	name string
}

func (e DirEntry) Name() string { return e.name }

// Identity is the Windows volume serial, file index, and observed link count.
// Its fields are private so callers cannot invent capture evidence.
type Identity struct {
	volume uint32
	index  uint64
	links  uint32
}

// Fingerprint contains handle-observed metadata used only to detect changes
// between a desktop preview and subsequent capture.
type Fingerprint struct {
	identity  Identity
	size      uint64
	writeTime uint64
}

func (f Fingerprint) Size() uint64                 { return f.size }
func (f Fingerprint) Identity() Identity           { return f.identity }
func (f Fingerprint) Equal(other Fingerprint) bool { return f == other }

func (i Identity) Valid() bool      { return i.volume != 0 && i.index != 0 && i.links != 0 }
func (i Identity) SingleLink() bool { return i.Valid() && i.links == 1 }

func (i Identity) Equal(other Identity) bool { return i == other }

func (i Identity) CanonicalBytes() [16]byte {
	var out [16]byte
	out[0] = byte(i.volume)
	out[1] = byte(i.volume >> 8)
	out[2] = byte(i.volume >> 16)
	out[3] = byte(i.volume >> 24)
	for n := 0; n < 8; n++ {
		out[4+n] = byte(i.index >> (8 * n))
	}
	out[12] = byte(i.links)
	out[13] = byte(i.links >> 8)
	out[14] = byte(i.links >> 16)
	out[15] = byte(i.links >> 24)
	return out
}

type CapturedFile struct {
	name        string
	data        []byte
	digest      [32]byte
	identity    Identity
	fingerprint Fingerprint
}

func newCapturedFile(name string, data []byte, identity Identity, fingerprint Fingerprint) CapturedFile {
	return CapturedFile{name: name, data: data, digest: sha256.Sum256(data), identity: identity, fingerprint: fingerprint}
}

func (c CapturedFile) Name() string             { return c.name }
func (c CapturedFile) Bytes() []byte            { return append([]byte(nil), c.data...) }
func (c CapturedFile) SHA256() [32]byte         { return c.digest }
func (c CapturedFile) Identity() Identity       { return c.identity }
func (c CapturedFile) Fingerprint() Fingerprint { return c.fingerprint }
func (c CapturedFile) Size() uint64             { return uint64(len(c.data)) }

func ValidateRelativeName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, `:\\`) {
		return false
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
		for _, r := range part {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
			len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
			return false
		}
	}
	return true
}
