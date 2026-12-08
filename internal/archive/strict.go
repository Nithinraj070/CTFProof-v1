// Package archive implements CTFProof's strict, data-only ZIP profile.
// Production entry points run this parser only inside the trusted worker.
package archive

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"sort"
	"strings"

	"ctfproof.local/ctfproof/internal/limits"
)

type FailureCode uint8

const (
	FailureNone FailureCode = iota
	FailureMalformed
	FailureUnsupported
	FailureUnsafePath
	FailureConflictingPaths
	FailureChecksum
	FailureResourceLimit
	FailureNestedArchive
	FailureWorker
	FailureWorkerTimeout
	FailureWorkerUnavailable
)

func (c FailureCode) String() string {
	switch c {
	case FailureMalformed:
		return "malformed_zip"
	case FailureUnsupported:
		return "unsupported_zip_feature"
	case FailureUnsafePath:
		return "unsafe_member_path"
	case FailureConflictingPaths:
		return "conflicting_member_paths"
	case FailureChecksum:
		return "crc_or_size_mismatch"
	case FailureResourceLimit:
		return "archive_resource_limit"
	case FailureNestedArchive:
		return "nested_archive_not_inspected"
	case FailureWorker:
		return "archive_worker_failed"
	case FailureWorkerTimeout:
		return "archive_worker_deadline"
	case FailureWorkerUnavailable:
		return "archive_worker_unavailable"
	default:
		return ""
	}
}

type Stats struct {
	EntryCount             uint32
	CompressedPayloadBytes uint64
	DecompressedBytes      uint64
}

// requestBudget is built by the trusted parent. The worker independently
// verifies each value against limits before using the request.
type requestBudget struct {
	inputBytes       uint64
	remainingEntries uint32
	entryOutputLimit uint64
	remainingOutput  uint64
	priorCompressed  uint64
	priorOutput      uint64
	entryRatio       uint64
	aggregateRatio   uint64
}

type zipMember struct {
	name                          string
	method, flags                 uint16
	crc, compressed, uncompressed uint32
	local                         uint32
	dataOffset                    uint64
}

type zipRange struct{ start, end uint64 }

func inspectData(data []byte, budget requestBudget) (Stats, FailureCode) {
	return inspectDataWithMembers(data, budget, nil, nil)
}

// The optional visitor receives member bytes only after size, stream, CRC, and
// nested-archive checks. Callers defer publication until the whole ZIP passes.
func inspectDataWithMembers(data []byte, budget requestBudget, want func(zipMember) bool, visit func(zipMember, []byte)) (Stats, FailureCode) {
	if uint64(len(data)) == 0 || uint64(len(data)) > budget.inputBytes ||
		budget.inputBytes > limits.MaxArchiveInputBytes ||
		budget.remainingEntries > limits.MaxArchiveEntries ||
		budget.entryOutputLimit > limits.MaxArchiveEntryOutputBytes ||
		budget.remainingOutput > limits.MaxTotalArchiveOutputBytes ||
		budget.priorCompressed > limits.MaxTotalArchiveInputBytes ||
		budget.priorOutput > limits.MaxTotalArchiveOutputBytes ||
		budget.entryRatio == 0 || budget.entryRatio > limits.MaxArchiveExpansionRatio ||
		budget.aggregateRatio == 0 || budget.aggregateRatio > limits.MaxArchiveExpansionRatio {
		return Stats{}, FailureResourceLimit
	}
	members, compressedBytes, failure := strictDirectory(data, budget.remainingEntries)
	if failure != FailureNone {
		return Stats{}, failure
	}
	if budget.priorCompressed > math.MaxUint64-compressedBytes {
		return Stats{}, FailureResourceLimit
	}
	combinedCompressed := budget.priorCompressed + compressedBytes
	if combinedCompressed > limits.MaxTotalArchiveInputBytes {
		return Stats{}, FailureResourceLimit
	}
	aggregateLimit, ok := ratioOutputLimit(combinedCompressed, budget.aggregateRatio)
	if !ok || budget.priorOutput > aggregateLimit {
		return Stats{}, FailureResourceLimit
	}
	remainingByRatio := aggregateLimit - budget.priorOutput
	allowedOutput := min(budget.remainingOutput, remainingByRatio)

	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) != len(members) {
		return Stats{}, FailureMalformed
	}
	buffer := make([]byte, limits.ArchiveInflateBufferBytes)
	var decompressed uint64
	for i, file := range reader.File {
		member := members[i]
		if file.Name != member.name || file.Method != member.method || file.Flags != member.flags ||
			file.CRC32 != member.crc || file.CompressedSize64 != uint64(member.compressed) ||
			file.UncompressedSize64 != uint64(member.uncompressed) {
			return Stats{}, FailureMalformed
		}
		declared := uint64(member.uncompressed)
		compressed := uint64(member.compressed)
		if declared > budget.entryOutputLimit || declared > budget.remainingOutput-decompressed || declared > allowedOutput-decompressed {
			return Stats{}, FailureResourceLimit
		}
		if compressed == 0 {
			if declared != 0 {
				return Stats{}, FailureResourceLimit
			}
		} else {
			entryLimit, ok := ratioOutputLimit(compressed, budget.entryRatio)
			if !ok || declared > entryLimit {
				return Stats{}, FailureResourceLimit
			}
		}
		start := int(member.dataOffset)
		end := start + int(member.compressed)
		if start < 0 || end < start || end > len(data) {
			return Stats{}, FailureMalformed
		}
		compressedReader := bytes.NewReader(data[start:end])
		var decoded io.ReadCloser
		if member.method == zip.Deflate {
			decoded = flate.NewReader(compressedReader)
		} else {
			decoded = io.NopCloser(compressedReader)
		}
		hash := crc32.NewIEEE()
		var got uint64
		var prefix [4]byte
		var text []byte
		collect := want != nil && want(member)
		if collect {
			text = make([]byte, 0, int(declared))
		}
		for {
			remainingEntry := min(budget.entryOutputLimit-got, declared-got)
			remainingTotal := min(budget.remainingOutput-decompressed, allowedOutput-decompressed)
			readCap := min(uint64(len(buffer)), remainingEntry+1, remainingTotal+1)
			n, readErr := decoded.Read(buffer[:int(readCap)])
			if n > 0 {
				if got < uint64(len(prefix)) {
					copy(prefix[got:], buffer[:min(uint64(n), uint64(len(prefix))-got)])
				}
				if got > math.MaxUint64-uint64(n) || decompressed > math.MaxUint64-uint64(n) {
					_ = decoded.Close()
					return Stats{}, FailureResourceLimit
				}
				got += uint64(n)
				decompressed += uint64(n)
				_, _ = hash.Write(buffer[:n])
				if got > declared || got > budget.entryOutputLimit ||
					decompressed > budget.remainingOutput || decompressed > allowedOutput {
					_ = decoded.Close()
					return Stats{}, FailureResourceLimit
				}
				if collect {
					text = append(text, buffer[:n]...)
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil || n == 0 {
				_ = decoded.Close()
				return Stats{}, FailureMalformed
			}
		}
		closeErr := decoded.Close()
		if closeErr != nil || got != declared || hash.Sum32() != member.crc || compressedReader.Len() != 0 {
			return Stats{}, FailureChecksum
		}
		if strings.HasSuffix(strings.ToLower(member.name), ".zip") ||
			bytes.Equal(prefix[:], []byte{'P', 'K', 3, 4}) ||
			bytes.Equal(prefix[:], []byte{'P', 'K', 5, 6}) {
			return Stats{}, FailureNestedArchive
		}
		if visit != nil {
			visit(member, text)
		}
	}
	return Stats{EntryCount: uint32(len(members)), CompressedPayloadBytes: compressedBytes, DecompressedBytes: decompressed}, FailureNone
}

func strictDirectory(data []byte, maxEntries uint32) ([]zipMember, uint64, FailureCode) {
	if len(data) < 22 {
		return nil, 0, FailureMalformed
	}
	eocd := len(data) - 22
	if read32(data[eocd:]) != 0x06054b50 || read16(data[eocd+20:]) != 0 {
		return nil, 0, FailureMalformed
	}
	if read16(data[eocd+4:]) != 0 || read16(data[eocd+6:]) != 0 || read16(data[eocd+8:]) != read16(data[eocd+10:]) {
		return nil, 0, FailureUnsupported
	}
	count16 := read16(data[eocd+10:])
	centralSize := uint64(read32(data[eocd+12:]))
	centralOffset := uint64(read32(data[eocd+16:]))
	if count16 == 0xffff || centralSize == math.MaxUint32 || centralOffset == math.MaxUint32 {
		return nil, 0, FailureUnsupported
	}
	count := uint32(count16)
	if count > maxEntries {
		return nil, 0, FailureResourceLimit
	}
	centralEnd, ok := checkedAdd(centralOffset, centralSize)
	if !ok || centralEnd != uint64(eocd) || centralOffset > uint64(len(data)) {
		return nil, 0, FailureMalformed
	}
	if centralSize > limits.MaxArchiveDirectoryBytes {
		return nil, 0, FailureResourceLimit
	}
	p := int(centralOffset)
	members := make([]zipMember, 0, count)
	ranges := make([]zipRange, 0, count)
	names := make([]string, 0, count)
	var compressedBytes uint64
	for i := uint32(0); i < count; i++ {
		if p > eocd-46 || read32(data[p:]) != 0x02014b50 {
			return nil, 0, FailureMalformed
		}
		flags, method := read16(data[p+8:]), read16(data[p+10:])
		crc, compressed, uncompressed := read32(data[p+16:]), read32(data[p+20:]), read32(data[p+24:])
		nameLength, extraLength, commentLength := int(read16(data[p+28:])), int(read16(data[p+30:])), int(read16(data[p+32:]))
		if read16(data[p+34:]) != 0 {
			return nil, 0, FailureUnsupported
		}
		if compressed == math.MaxUint32 || uncompressed == math.MaxUint32 || read32(data[p+42:]) == math.MaxUint32 {
			return nil, 0, FailureUnsupported
		}
		if extraLength != 0 || commentLength != 0 {
			return nil, 0, FailureUnsupported
		}
		if flags&^(uint16(0x0808)|uint16(0x0006)) != 0 || flags&1 != 0 ||
			(method != zip.Store && method != zip.Deflate) || (method == zip.Store && flags&6 != 0) {
			return nil, 0, FailureUnsupported
		}
		centralRecordEnd := p + 46 + nameLength
		if centralRecordEnd < p || centralRecordEnd > eocd {
			return nil, 0, FailureMalformed
		}
		nameBytes := data[p+46 : centralRecordEnd]
		name := string(nameBytes)
		if !validMemberName(name) || strings.HasSuffix(name, "/") {
			return nil, 0, FailureUnsafePath
		}
		creatorOS := read16(data[p+4:]) >> 8
		attributes := read32(data[p+38:])
		dosAttributes := uint16(attributes)
		const dosSpecial = uint16(0x0008 | 0x0010 | 0x0040 | 0x0400) // volume, directory, device, reparse point
		if dosAttributes&dosSpecial != 0 {
			return nil, 0, FailureUnsupported
		}
		switch creatorOS {
		case 3, 19: // Unix, macOS
			unixMode := (attributes >> 16) & 0xffff
			kind := unixMode & 0170000
			if kind != 0 && kind != 0100000 {
				return nil, 0, FailureUnsupported
			}
		case 0, 11, 14: // FAT, NTFS, VFAT; DOS attributes above define file type
			if ((attributes >> 16) & 0170000) != 0 {
				return nil, 0, FailureUnsupported
			}
		default:
			return nil, 0, FailureUnsupported
		}
		localOffset := uint64(read32(data[p+42:]))
		if localOffset > uint64(len(data)) || localOffset > uint64(math.MaxInt) {
			return nil, 0, FailureMalformed
		}
		local := int(localOffset)
		if local > len(data)-30 || read32(data[local:]) != 0x04034b50 {
			return nil, 0, FailureMalformed
		}
		localFlags, localMethod := read16(data[local+6:]), read16(data[local+8:])
		localCRC, localCompressed, localUncompressed := read32(data[local+14:]), read32(data[local+18:]), read32(data[local+22:])
		localNameLength, localExtraLength := int(read16(data[local+26:])), int(read16(data[local+28:]))
		if localFlags != flags || localMethod != method || read16(data[local+4:]) != read16(data[p+6:]) ||
			read16(data[local+10:]) != read16(data[p+12:]) || read16(data[local+12:]) != read16(data[p+14:]) {
			return nil, 0, FailureMalformed
		}
		if localExtraLength != 0 {
			return nil, 0, FailureUnsupported
		}
		if localNameLength != nameLength || local > len(data)-30-localNameLength ||
			!bytes.Equal(data[local+30:local+30+localNameLength], nameBytes) {
			return nil, 0, FailureMalformed
		}
		if flags&8 == 0 {
			if localCRC != crc || localCompressed != compressed || localUncompressed != uncompressed {
				return nil, 0, FailureMalformed
			}
		} else if localCRC != 0 || localCompressed != 0 || localUncompressed != 0 {
			return nil, 0, FailureMalformed
		}
		dataStart, ok := checkedAdd(localOffset, uint64(30+localNameLength+localExtraLength))
		if !ok {
			return nil, 0, FailureMalformed
		}
		dataEnd, ok := checkedAdd(dataStart, uint64(compressed))
		if !ok || dataEnd > centralOffset {
			return nil, 0, FailureMalformed
		}
		rangeEnd := dataEnd
		if flags&8 != 0 {
			rangeEnd, ok = checkedAdd(dataEnd, 16)
			if !ok || rangeEnd > centralOffset || dataEnd > uint64(len(data)-16) ||
				read32(data[int(dataEnd):]) != 0x08074b50 || read32(data[int(dataEnd)+4:]) != crc ||
				read32(data[int(dataEnd)+8:]) != compressed || read32(data[int(dataEnd)+12:]) != uncompressed {
				return nil, 0, FailureMalformed
			}
		}
		if method == zip.Store && compressed != uncompressed {
			return nil, 0, FailureMalformed
		}
		if compressedBytes > math.MaxUint64-uint64(compressed) {
			return nil, 0, FailureResourceLimit
		}
		compressedBytes += uint64(compressed)
		ranges = append(ranges, zipRange{localOffset, rangeEnd})
		names = append(names, name)
		members = append(members, zipMember{name: name, method: method, flags: flags, crc: crc, compressed: compressed, uncompressed: uncompressed, local: uint32(localOffset), dataOffset: dataStart})
		p = centralRecordEnd
	}
	if p != eocd {
		return nil, 0, FailureMalformed
	}
	if pathFailure := validateMemberSet(names); pathFailure != FailureNone {
		return nil, 0, pathFailure
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	var cursor uint64
	for _, item := range ranges {
		if item.start != cursor || item.end < item.start {
			return nil, 0, FailureMalformed
		}
		cursor = item.end
	}
	if cursor != centralOffset {
		return nil, 0, FailureMalformed
	}
	return members, compressedBytes, FailureNone
}

func validateMemberSet(names []string) FailureCode {
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			return FailureConflictingPaths
		}
		seen[key] = struct{}{}
	}
	for name := range seen {
		parts := strings.Split(name, "/")
		for i := 1; i < len(parts); i++ {
			if _, exists := seen[strings.Join(parts[:i], "/")]; exists {
				return FailureConflictingPaths
			}
		}
	}
	return FailureNone
}

func validMemberName(name string) bool {
	if name == "" || len(name) > limits.MaxPathBytes || strings.Count(name, "/") >= limits.MaxPathDepth ||
		strings.ContainsAny(name, "\\:"+"\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	for _, r := range name {
		if r < 32 || r > 126 {
			return false
		}
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || component == "." || component == ".." || strings.TrimRight(component, " .") != component || strings.ContainsAny(component, `*?<>|"`) {
			return false
		}
		stem := strings.TrimRight(strings.ToUpper(strings.SplitN(component, ".", 2)[0]), " .")
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
			stem == "CONIN$" || stem == "CONOUT$" ||
			(len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9') {
			return false
		}
	}
	return true
}

func ratioOutputLimit(compressed, ratio uint64) (uint64, bool) {
	if ratio == 0 || compressed > math.MaxUint64/ratio {
		return 0, false
	}
	return compressed * ratio, true
}

func checkedAdd(a, b uint64) (uint64, bool) {
	if a > math.MaxUint64-b {
		return 0, false
	}
	return a + b, true
}

func read16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func read32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
