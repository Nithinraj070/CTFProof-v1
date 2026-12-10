// Package snapshot stores the exact bytes captured through verified source
// handles. Its public methods return copies so callers cannot mutate contents.
package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io/fs"
	"sort"
	"strings"

	"ctfproof.local/ctfproof/internal/securefs"
)

var ErrInvalidSnapshot = errors.New("snapshot is invalid or incomplete")

type Entry struct {
	name     string
	data     []byte
	digest   [32]byte
	identity securefs.Identity
}

func (e Entry) Name() string  { return e.name }
func (e Entry) Bytes() []byte { return append([]byte(nil), e.data...) }

// Reader returns a read-only cursor over immutable captured bytes without
// making another full-size copy of the entry.
func (e Entry) Reader() *bytes.Reader { return bytes.NewReader(e.data) }

// Prefix returns a copy of at most limit captured bytes for bounded format
// identification. Mutating the returned slice cannot change snapshot data.
func (e Entry) Prefix(limit uint64) []byte {
	if limit > uint64(len(e.data)) {
		limit = uint64(len(e.data))
	}
	return append([]byte(nil), e.data[:int(limit)]...)
}
func (e Entry) SHA256() [32]byte            { return e.digest }
func (e Entry) Identity() securefs.Identity { return e.identity }
func (e Entry) Size() uint64                { return uint64(len(e.data)) }

type Snapshot struct {
	entries []Entry
	digest  [32]byte
	total   uint64
	ready   bool
}

func New(captured []securefs.CapturedFile, maxTotal uint64) (Snapshot, error) {
	if len(captured) == 0 || len(captured) > 10_000 {
		return Snapshot{}, ErrInvalidSnapshot
	}
	entries := make([]Entry, 0, len(captured))
	var total uint64
	for _, item := range captured {
		name := item.Name()
		data := item.Bytes()
		identity := item.Identity()
		if !validName(name) || !identity.SingleLink() {
			return Snapshot{}, ErrInvalidSnapshot
		}
		if total > maxTotal || uint64(len(data)) > maxTotal-total {
			return Snapshot{}, ErrInvalidSnapshot
		}
		digest := sha256.Sum256(data)
		if digest != item.SHA256() {
			return Snapshot{}, ErrInvalidSnapshot
		}
		total += uint64(len(data))
		entries = append(entries, Entry{name: name, data: data, digest: digest, identity: identity})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	for i := 1; i < len(entries); i++ {
		if strings.EqualFold(entries[i-1].name, entries[i].name) {
			return Snapshot{}, ErrInvalidSnapshot
		}
	}
	out := Snapshot{entries: entries, total: total, ready: true}
	out.digest = out.computeDigest()
	if !out.Verify() {
		return Snapshot{}, ErrInvalidSnapshot
	}
	return out, nil
}

func (s Snapshot) Digest() [32]byte   { return s.digest }
func (s Snapshot) FileCount() uint64  { return uint64(len(s.entries)) }
func (s Snapshot) TotalBytes() uint64 { return s.total }

func (s Snapshot) Entries() ([]Entry, error) {
	if !s.Verify() {
		return nil, ErrInvalidSnapshot
	}
	return append([]Entry(nil), s.entries...), nil
}

// SelectIDs creates a new immutable snapshot containing only the selected
// 1-based entries from this verified snapshot. IDs must be unique, in range,
// and in snapshot order so the caller cannot introduce duplicate or
// differently ordered sources while applying a validated scope.
func (s Snapshot) SelectIDs(ids []uint32, maxTotal uint64) (Snapshot, error) {
	if !s.Verify() || len(ids) == 0 || len(ids) > len(s.entries) {
		return Snapshot{}, ErrInvalidSnapshot
	}
	entries := make([]Entry, 0, len(ids))
	var total uint64
	var previous uint32
	for _, id := range ids {
		if id == 0 || id > uint32(len(s.entries)) || id <= previous {
			return Snapshot{}, ErrInvalidSnapshot
		}
		previous = id
		entry := s.entries[id-1]
		if total > maxTotal || entry.Size() > maxTotal-total || sha256.Sum256(entry.data) != entry.digest || !entry.identity.SingleLink() {
			return Snapshot{}, ErrInvalidSnapshot
		}
		total += entry.Size()
		entry.data = append([]byte(nil), entry.data...)
		entries = append(entries, entry)
	}
	selected := Snapshot{entries: entries, total: total, ready: true}
	selected.digest = selected.computeDigest()
	if !selected.Verify() {
		return Snapshot{}, ErrInvalidSnapshot
	}
	return selected, nil
}

func (s Snapshot) Verify() bool {
	if !s.ready || len(s.entries) == 0 || s.computeDigest() != s.digest {
		return false
	}
	var total uint64
	for i, e := range s.entries {
		if !validName(e.name) || !e.identity.SingleLink() || sha256.Sum256(e.data) != e.digest {
			return false
		}
		if i > 0 && (s.entries[i-1].name >= e.name || strings.EqualFold(s.entries[i-1].name, e.name)) {
			return false
		}
		if total > ^uint64(0)-uint64(len(e.data)) {
			return false
		}
		total += uint64(len(e.data))
	}
	return total == s.total
}

func (s Snapshot) computeDigest() [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("CTFProof snapshot v1\x00"))
	for _, e := range s.entries {
		writeField(h, []byte(e.name))
		_, _ = h.Write(e.digest[:])
		identity := e.identity.CanonicalBytes()
		_, _ = h.Write(identity[:])
		var size [8]byte
		binary.LittleEndian.PutUint64(size[:], uint64(len(e.data)))
		_, _ = h.Write(size[:])
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func writeField(h hash.Hash, data []byte) {
	var length [4]byte
	binary.LittleEndian.PutUint32(length[:], uint32(len(data)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(data)
}

func validName(name string) bool {
	return name != "" && name != "." && fs.ValidPath(name) && !strings.HasPrefix(name, "/")
}
