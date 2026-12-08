package archive

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"math"
	"os"
	"testing"
	"time"

	"ctfproof.local/ctfproof/internal/limits"
)

type testEntry struct {
	name   string
	data   []byte
	method uint16
	mode   os.FileMode
}

func defaultBudget() requestBudget {
	return requestBudget{
		inputBytes:       limits.MaxArchiveInputBytes,
		remainingEntries: limits.MaxArchiveEntries,
		entryOutputLimit: limits.MaxArchiveEntryOutputBytes,
		remainingOutput:  limits.MaxTotalArchiveOutputBytes,
		entryRatio:       limits.MaxArchiveExpansionRatio,
		aggregateRatio:   limits.MaxArchiveExpansionRatio,
	}
}

func makeZIP(t *testing.T, entries ...testEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, item := range entries {
		header := &zip.FileHeader{Name: item.name, Method: item.method, Modified: time.Time{}}
		if item.mode != 0 {
			header.SetMode(item.mode)
		} else {
			header.SetMode(0644)
		}
		part, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatalf("make synthetic ZIP member: %v", err)
		}
		if _, err := part.Write(item.data); err != nil {
			t.Fatalf("write synthetic ZIP member: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close synthetic ZIP: %v", err)
	}
	return buffer.Bytes()
}

func expectAccepted(t *testing.T, data []byte, budget requestBudget) Stats {
	t.Helper()
	stats, failure := inspectData(data, budget)
	if failure != FailureNone {
		t.Fatalf("strict ZIP rejected valid fixture: %s", failure)
	}
	return stats
}

func expectRejected(t *testing.T, data []byte, budget requestBudget, want FailureCode) {
	t.Helper()
	_, failure := inspectData(data, budget)
	if failure == FailureNone {
		t.Fatal("strict ZIP accepted rejected fixture")
	}
	if want != FailureNone && failure != want {
		t.Fatalf("failure=%s, want=%s", failure, want)
	}
}

func eocdOffset(data []byte) int { return len(data) - 22 }
func centralOffset(data []byte) int {
	return int(binary.LittleEndian.Uint32(data[eocdOffset(data)+16:]))
}

func setCentralAttributes(data []byte, attrs uint32) []byte {
	data = append([]byte(nil), data...)
	central := centralOffset(data)
	binary.LittleEndian.PutUint32(data[central+38:], attrs)
	return data
}

func setCreatorOS(data []byte, creator byte) []byte {
	data = append([]byte(nil), data...)
	central := centralOffset(data)
	data[central+5] = creator
	return data
}

func addExtraField(data []byte, id uint16) []byte {
	data = append([]byte(nil), data...)
	oldEnd := eocdOffset(data)
	oldCentral := centralOffset(data)
	oldCentralSize := binary.LittleEndian.Uint32(data[oldEnd+12:])
	nameLen := int(binary.LittleEndian.Uint16(data[26:]))
	extra := []byte{byte(id), byte(id >> 8), 0, 0}
	localExtraAt := 30 + nameLen
	data = append(data[:localExtraAt], append(extra, data[localExtraAt:]...)...)
	binary.LittleEndian.PutUint16(data[28:], 4)
	newCentral := oldCentral + 4
	centralExtraAt := newCentral + 46 + int(binary.LittleEndian.Uint16(data[newCentral+28:]))
	data = append(data[:centralExtraAt], append(extra, data[centralExtraAt:]...)...)
	binary.LittleEndian.PutUint16(data[newCentral+30:], 4)
	newEnd := eocdOffset(data)
	binary.LittleEndian.PutUint32(data[newEnd+12:], oldCentralSize+4)
	binary.LittleEndian.PutUint32(data[newEnd+16:], uint32(newCentral))
	return data
}

func TestStrictProfileAcceptsValidArchives(t *testing.T) {
	tests := []struct {
		name    string
		archive []byte
		entries uint32
	}{
		{"empty", makeZIP(t), 0},
		{"stored", makeZIP(t, testEntry{name: "readme.txt", data: []byte("plain"), method: zip.Store}), 1},
		{"deflated", makeZIP(t, testEntry{name: "readme.txt", data: []byte("small text"), method: zip.Deflate}), 1},
		{"multiple", makeZIP(t,
			testEntry{name: "one.txt", data: []byte("one"), method: zip.Store},
			testEntry{name: "two.txt", data: []byte("two"), method: zip.Deflate}), 2},
		{"signed-descriptor", makeZIP(t, testEntry{name: "stream.txt", data: []byte("descriptor"), method: zip.Deflate}), 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stats := expectAccepted(t, tc.archive, defaultBudget())
			if stats.EntryCount != tc.entries {
				t.Fatalf("entry count=%d, want=%d", stats.EntryCount, tc.entries)
			}
		})
	}
}

func TestStrictProfileRejectsMalformedAndUnsupportedStructures(t *testing.T) {
	base := makeZIP(t, testEntry{name: "safe", data: []byte("sample"), method: zip.Store})
	tests := []struct {
		name string
		make func() []byte
		want FailureCode
	}{
		{"truncated-header", func() []byte { return append([]byte(nil), base[:10]...) }, FailureMalformed},
		{"invalid-central-offset", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[eocdOffset(b)+16:], 0xfffffff0)
			return b
		}, FailureMalformed},
		{"invalid-local-offset", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[centralOffset(b)+42:], 0xfffffffe)
			return b
		}, FailureMalformed},
		{"duplicate-member", func() []byte {
			return makeZIP(t, testEntry{name: "same", method: zip.Store}, testEntry{name: "same", method: zip.Store})
		}, FailureConflictingPaths},
		{"case-conflict", func() []byte {
			return makeZIP(t, testEntry{name: "same", method: zip.Store}, testEntry{name: "SAME", method: zip.Store})
		}, FailureConflictingPaths},
		{"file-directory-conflict", func() []byte {
			return makeZIP(t, testEntry{name: "a", method: zip.Store}, testEntry{name: "a/b", method: zip.Store})
		}, FailureConflictingPaths},
		{"overlapping-local-ranges", func() []byte {
			b := makeZIP(t, testEntry{name: "one", method: zip.Store}, testEntry{name: "two", method: zip.Store})
			cd := centralOffset(b)
			second := cd + 46 + int(binary.LittleEndian.Uint16(b[cd+28:]))
			binary.LittleEndian.PutUint32(b[second+42:], 0)
			return b
		}, FailureMalformed},
		{"crc-mismatch", func() []byte { b := append([]byte(nil), base...); b[30+len("safe")] ^= 0x40; return b }, FailureChecksum},
		{"zip64-size-sentinel", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[centralOffset(b)+20:], math.MaxUint32)
			return b
		}, FailureUnsupported},
		{"zip64-offset-sentinel", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[centralOffset(b)+42:], math.MaxUint32)
			return b
		}, FailureUnsupported},
		{"zip64-extra-field", func() []byte { return addExtraField(base, 1) }, FailureUnsupported},
		{"unknown-extra-field", func() []byte { return addExtraField(base, 0xcafe) }, FailureUnsupported},
		{"multi-disk-eocd", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint16(b[eocdOffset(b)+4:], 1)
			return b
		}, FailureUnsupported},
		{"multi-disk-member", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint16(b[centralOffset(b)+34:], 1)
			return b
		}, FailureUnsupported},
		{"encrypted", func() []byte { b := append([]byte(nil), base...); b[6] |= 1; b[centralOffset(b)+8] |= 1; return b }, FailureUnsupported},
		{"unsupported-method", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint16(b[8:], 99)
			binary.LittleEndian.PutUint16(b[centralOffset(b)+10:], 99)
			return b
		}, FailureUnsupported},
		{"archive-comment", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint16(b[eocdOffset(b)+20:], 1)
			return b
		}, FailureMalformed},
		{"central-member-comment", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint16(b[centralOffset(b)+32:], 1)
			return b
		}, FailureUnsupported},
		{"sfx-preamble", func() []byte { return append([]byte("MZ"), base...) }, FailureMalformed},
		{"trailing-data", func() []byte { return append(append([]byte(nil), base...), 0x7f) }, FailureMalformed},
		{"absolute-path", func() []byte { return renameFirstMember(base, "/abc") }, FailureUnsafePath},
		{"drive-path", func() []byte { return renameFirstMember(base, "C:ab") }, FailureUnsafePath},
		{"traversal-path", func() []byte { return renameFirstMember(base, "../x") }, FailureUnsafePath},
		{"unc-path", func() []byte { return renameFirstMember(base, "//ab") }, FailureUnsafePath},
		{"backslash-path", func() []byte { return renameFirstMember(base, "a\\b.") }, FailureUnsafePath},
		{"directory-entry", func() []byte { return renameFirstMember(base, "a///") }, FailureUnsafePath},
		{"invalid-utf8-name", func() []byte {
			b := append([]byte(nil), base...)
			b[30] = 0xff
			b[centralOffset(b)+46] = 0xff
			return b
		}, FailureUnsafePath},
		{"symlink-entry", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[centralOffset(b)+38:], uint32(0120777)<<16)
			return b
		}, FailureUnsupported},
		{"special-entry", func() []byte {
			b := append([]byte(nil), base...)
			binary.LittleEndian.PutUint32(b[centralOffset(b)+38:], uint32(0020000)<<16)
			return b
		}, FailureUnsupported},
		{"dos-directory-attribute", func() []byte { return setCentralAttributes(base, 0x10) }, FailureUnsupported},
		{"fat-dos-directory-metadata", func() []byte { return setCreatorOS(setCentralAttributes(base, 0x10), 0) }, FailureUnsupported},
		{"fat-conflicting-unix-type-metadata", func() []byte { return setCreatorOS(base, 0) }, FailureUnsupported},
		{"dos-volume-attribute", func() []byte { return setCentralAttributes(base, 0x08) }, FailureUnsupported},
		{"dos-device-attribute", func() []byte { return setCentralAttributes(base, 0x40) }, FailureUnsupported},
		{"dos-reparse-attribute", func() []byte { return setCentralAttributes(base, 0x400) }, FailureUnsupported},
		{"unsupported-creator-os", func() []byte { return setCreatorOS(base, 7) }, FailureUnsupported},
		{"console-input-device", func() []byte {
			return makeZIP(t, testEntry{name: "CONIN$", method: zip.Store})
		}, FailureUnsafePath},
		{"console-output-device-with-extension", func() []byte {
			return makeZIP(t, testEntry{name: "CONOUT$.txt", method: zip.Store})
		}, FailureUnsafePath},
		{"device-name-with-space-before-extension", func() []byte {
			return makeZIP(t, testEntry{name: "CON .txt", method: zip.Store})
		}, FailureUnsafePath},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { expectRejected(t, tc.make(), defaultBudget(), tc.want) })
	}
}

func TestStrictProfileRejectsBadDescriptorAndNestedArchive(t *testing.T) {
	withDescriptor := makeZIP(t, testEntry{name: "stream", data: []byte("payload"), method: zip.Deflate})
	cd := centralOffset(withDescriptor)
	if cd < 16 || binary.LittleEndian.Uint32(withDescriptor[cd-16:]) != 0x08074b50 {
		t.Fatal("synthetic ZIP writer did not create the expected signed descriptor")
	}
	badDescriptor := append([]byte(nil), withDescriptor...)
	badDescriptor[cd-16] ^= 0x10
	expectRejected(t, badDescriptor, defaultBudget(), FailureMalformed)

	nested := makeZIP(t, testEntry{name: "inner.zip", data: []byte("plain"), method: zip.Store})
	expectRejected(t, nested, defaultBudget(), FailureNestedArchive)
	nestedMagic := makeZIP(t, testEntry{name: "payload.bin", data: []byte("PK\x03\x04"), method: zip.Store})
	expectRejected(t, nestedMagic, defaultBudget(), FailureNestedArchive)
}

func TestStrictProfileEnforcesExactBudgetsAndGlobalRatios(t *testing.T) {
	data := makeZIP(t, testEntry{name: "x", data: []byte("abc"), method: zip.Store})
	budget := defaultBudget()
	budget.remainingEntries = 1
	budget.entryOutputLimit = 3
	budget.remainingOutput = 3
	stats := expectAccepted(t, data, budget)
	if stats.EntryCount != 1 || stats.DecompressedBytes != 3 || stats.CompressedPayloadBytes != 3 {
		t.Fatalf("unexpected exact-boundary metrics: %+v", stats)
	}
	budget.remainingEntries = 0
	expectRejected(t, data, budget, FailureResourceLimit)
	budget = defaultBudget()
	budget.entryOutputLimit = 2
	expectRejected(t, data, budget, FailureResourceLimit)
	budget = defaultBudget()
	budget.remainingOutput = 2
	expectRejected(t, data, budget, FailureResourceLimit)

	first := makeZIP(t, testEntry{name: "first", data: bytes.Repeat([]byte("a"), 100), method: zip.Store})
	firstBudget := defaultBudget()
	firstBudget.aggregateRatio = 1
	firstBudget.entryRatio = 100
	firstStats := expectAccepted(t, first, firstBudget)
	second := makeZIP(t, testEntry{name: "second", data: bytes.Repeat([]byte("b"), 100), method: zip.Deflate})
	secondBudget := defaultBudget()
	secondBudget.priorCompressed = firstStats.CompressedPayloadBytes
	secondBudget.priorOutput = firstStats.DecompressedBytes
	secondBudget.aggregateRatio = 1
	secondBudget.entryRatio = 100
	expectRejected(t, second, secondBudget, FailureResourceLimit)

	if _, ok := ratioOutputLimit(math.MaxUint64, 2); ok {
		t.Fatal("ratio multiplication overflow was accepted")
	}
	if _, ok := checkedAdd(math.MaxUint64, 1); ok {
		t.Fatal("byte-accounting overflow was accepted")
	}
}

func TestStrictProfileEnforcesActualStreamingOutputAndEntryCount(t *testing.T) {
	actual := bytes.Repeat([]byte("x"), 1<<20)
	var compressed bytes.Buffer
	deflater, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deflater.Write(actual); err != nil {
		t.Fatal(err)
	}
	if err := deflater.Close(); err != nil {
		t.Fatal(err)
	}
	var archiveBytes bytes.Buffer
	writer := zip.NewWriter(&archiveBytes)
	header := &zip.FileHeader{Name: "lying-size", Method: zip.Deflate, Modified: time.Time{}, CRC32: crc32.ChecksumIEEE(actual), CompressedSize64: uint64(compressed.Len()), UncompressedSize64: 1}
	part, err := writer.CreateRaw(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(compressed.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	budget := defaultBudget()
	budget.entryOutputLimit = 8
	budget.remainingOutput = 8
	expectRejected(t, archiveBytes.Bytes(), budget, FailureResourceLimit)

	tooMany := make([]testEntry, limits.MaxArchiveEntries+1)
	for i := range tooMany {
		tooMany[i] = testEntry{name: "f" + string(rune('A'+i/26)) + string(rune('A'+i%26)), method: zip.Store}
	}
	tooManyZIP := makeZIP(t, tooMany...)
	budget = defaultBudget()
	budget.remainingEntries = limits.MaxArchiveEntries
	expectRejected(t, tooManyZIP, budget, FailureResourceLimit)
}

func renameFirstMember(data []byte, name string) []byte {
	data = append([]byte(nil), data...)
	if len(data) < 22 || len(name) != int(binary.LittleEndian.Uint16(data[26:])) {
		panic("synthetic path mutation must preserve filename length")
	}
	copy(data[30:30+len(name)], name)
	cd := centralOffset(data)
	copy(data[cd+46:cd+46+len(name)], name)
	return data
}
