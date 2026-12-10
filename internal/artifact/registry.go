// Package artifact defines the bounded, versioned V2 inspection contracts.
// Profiles remain discovery-only until their parsers and isolation gates pass.
package artifact

import (
	"bytes"
	"path/filepath"
	"strings"
)

const RegistryVersion = "ctfproof.artifact-registry/v1"

type Format string

const (
	FormatText     Format = "text"
	FormatRawBytes Format = "raw-bytes"
	FormatZIP      Format = "zip"
	FormatTAR      Format = "tar"
	FormatGZIP     Format = "gzip"
	FormatPCAP     Format = "pcap"
	FormatPCAPNG   Format = "pcapng"
	FormatPDF      Format = "pdf"
	FormatOOXML    Format = "ooxml-package"
	FormatPNG      Format = "png"
	FormatJPEG     Format = "jpeg"
	FormatGIF      Format = "gif"
	FormatPE       Format = "pe-candidate"
	FormatELF      Format = "elf-candidate"
	FormatMachO    Format = "macho-candidate"
	FormatEWF      Format = "ewf-candidate"
)

type Confidence string

const (
	ConfidenceUnknown   Confidence = "unknown"
	ConfidenceHint      Confidence = "extension-hint"
	ConfidenceSignature Confidence = "signature-candidate"
	ConfidenceAmbiguous Confidence = "ambiguous-candidates"
	ConfidenceMismatch  Confidence = "extension-signature-mismatch"
)

type Candidate struct {
	Format     Format
	Confidence Confidence
	Enabled    bool
}

type Profile struct {
	Format      Format
	Version     string
	Extensions  []string
	SignatureID string
	Surfaces    []string
	Limits      Limits
	Enabled     bool
}

type Limits struct {
	MaxInputBytes   uint64
	MaxOutputBytes  uint64
	MaxEntries      uint64
	MaxDepth        uint32
	MaxFindings     uint32
	MaxResponseSize uint32
}

// Registry is an immutable copy of the trusted built-in profile table.
type Registry struct {
	profiles []Profile
}

func NewRegistry() Registry {
	return Registry{profiles: []Profile{
		{Format: FormatText, Version: "text-v1", Extensions: []string{".txt", ".md", ".log", ".py", ".go", ".js", ".ts", ".json", ".xml", ".html", ".css", ".yml", ".yaml", ".ini", ".cfg", ".toml", ".sh", ".bat", ".ps1", ".env", ".pem", ".key"}, SignatureID: "strict-utf8-pending", Surfaces: []string{"decoded-text"}, Limits: defaultLimits()},
		{Format: FormatZIP, Version: "zip-strict-v1", Extensions: []string{".zip", ".docx", ".xlsx", ".pptx"}, SignatureID: "pkzip-local-or-empty", Surfaces: []string{"member-bytes"}, Limits: defaultLimits()},
		{Format: FormatTAR, Version: "tar-v1", Extensions: []string{".tar"}, SignatureID: "ustar-header", Surfaces: []string{"member-bytes"}, Limits: defaultLimits()},
		{Format: FormatGZIP, Version: "gzip-single-v1", Extensions: []string{".gz", ".gzip"}, SignatureID: "gzip-header", Surfaces: []string{"decompressed-stream"}, Limits: defaultLimits()},
		{Format: FormatPCAP, Version: "pcap-v1", Extensions: []string{".pcap", ".cap"}, SignatureID: "pcap-magic", Surfaces: []string{"packet-payload"}, Limits: defaultLimits()},
		{Format: FormatPCAPNG, Version: "pcapng-v1", Extensions: []string{".pcapng"}, SignatureID: "pcapng-section-header", Surfaces: []string{"packet-payload"}, Limits: defaultLimits()},
		{Format: FormatPDF, Version: "pdf-text-v1", Extensions: []string{".pdf"}, SignatureID: "pdf-header", Surfaces: []string{"metadata", "decoded-text"}, Limits: defaultLimits()},
		{Format: FormatOOXML, Version: "ooxml-text-v1", Extensions: []string{".docx", ".xlsx", ".pptx"}, SignatureID: "zip-package-parts-pending", Surfaces: []string{"package-relationships", "metadata", "decoded-text"}, Limits: defaultLimits()},
		{Format: FormatPNG, Version: "png-metadata-v1", Extensions: []string{".png"}, SignatureID: "png-signature", Surfaces: []string{"metadata"}, Limits: defaultLimits()},
		{Format: FormatJPEG, Version: "jpeg-metadata-v1", Extensions: []string{".jpg", ".jpeg"}, SignatureID: "jpeg-marker", Surfaces: []string{"metadata"}, Limits: defaultLimits()},
		{Format: FormatGIF, Version: "gif-metadata-v1", Extensions: []string{".gif"}, SignatureID: "gif-header", Surfaces: []string{"metadata"}, Limits: defaultLimits()},
		{Format: FormatPE, Version: "pe-static-v1", Extensions: []string{".exe", ".dll", ".sys"}, SignatureID: "mz-needs-pe-offset-validation", Surfaces: []string{"headers", "sections", "resources", "bounded-strings"}, Limits: defaultLimits()},
		{Format: FormatELF, Version: "elf-static-v1", Extensions: []string{".elf", ".so"}, SignatureID: "elf-magic", Surfaces: []string{"headers", "sections", "bounded-strings"}, Limits: defaultLimits()},
		{Format: FormatMachO, Version: "macho-static-v1", Extensions: []string{".macho", ".dylib"}, SignatureID: "macho-byte-order-magic", Surfaces: []string{"headers", "sections", "bounded-strings"}, Limits: defaultLimits()},
		{Format: FormatEWF, Version: "ewf-metadata-v1", Extensions: []string{".e01", ".ex01", ".s01"}, SignatureID: "ewf-segment-magic", Surfaces: []string{"segment-metadata"}, Limits: defaultLimits()},
	}}
}

func defaultLimits() Limits {
	return Limits{MaxInputBytes: 16 << 20, MaxOutputBytes: 16 << 20, MaxEntries: 1000, MaxDepth: 0, MaxFindings: 1000, MaxResponseSize: 1 << 20}
}

func (r Registry) Profiles() []Profile {
	profiles := make([]Profile, len(r.profiles))
	for i, profile := range r.profiles {
		profiles[i] = profile
		profiles[i].Extensions = append([]string(nil), profile.Extensions...)
		profiles[i].Surfaces = append([]string(nil), profile.Surfaces...)
	}
	return profiles
}

// Identify uses a bounded signature prefix and a filename hint. A positive
// signature is only a candidate, never a claim that the format was validated.
func (r Registry) Identify(name string, prefix []byte) []Candidate {
	if len(prefix) > MaxProbeBytes {
		prefix = prefix[:MaxProbeBytes]
	}
	ext := strings.ToLower(filepath.Ext(name))
	hints := make(map[Format]bool)
	for _, profile := range r.profiles {
		for _, candidateExtension := range profile.Extensions {
			if ext == candidateExtension {
				hints[profile.Format] = true
			}
		}
	}
	signatures := signatureCandidates(prefix)
	if len(signatures) == 0 {
		result := make([]Candidate, 0, len(hints))
		for _, profile := range r.profiles {
			if hints[profile.Format] {
				result = append(result, Candidate{Format: profile.Format, Confidence: ConfidenceHint, Enabled: profile.Enabled})
			}
		}
		return result
	}
	var candidates []Candidate
	for _, profile := range r.profiles {
		if signatures[profile.Format] {
			confidence := ConfidenceSignature
			if len(signatures) > 1 || profile.Format == FormatZIP && hints[FormatOOXML] {
				confidence = ConfidenceAmbiguous
			} else if len(hints) > 0 && !hints[profile.Format] {
				confidence = ConfidenceMismatch
			}
			candidates = append(candidates, Candidate{Format: profile.Format, Confidence: confidence, Enabled: profile.Enabled})
		}
	}
	if signatures[FormatZIP] && hints[FormatOOXML] {
		candidates = append(candidates, Candidate{Format: FormatOOXML, Confidence: ConfidenceAmbiguous})
	}
	return candidates
}

const MaxProbeBytes = 512

func signatureCandidates(prefix []byte) map[Format]bool {
	candidates := make(map[Format]bool)
	if bytes.HasPrefix(prefix, []byte("PK\x03\x04")) || bytes.HasPrefix(prefix, []byte("PK\x05\x06")) || bytes.HasPrefix(prefix, []byte("PK\x07\x08")) {
		candidates[FormatZIP] = true
	}
	if bytes.HasPrefix(prefix, []byte("\x1f\x8b")) {
		candidates[FormatGZIP] = true
	}
	if len(prefix) >= 262 && string(prefix[257:262]) == "ustar" {
		candidates[FormatTAR] = true
	}
	if bytes.HasPrefix(prefix, []byte("\x0a\x0d\x0d\x0a")) {
		candidates[FormatPCAPNG] = true
	}
	if len(prefix) >= 4 {
		magic := [4]byte{prefix[0], prefix[1], prefix[2], prefix[3]}
		switch magic {
		case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0xc3, 0xd4}, [4]byte{0x4d, 0x3c, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
			candidates[FormatPCAP] = true
		case [4]byte{0x7f, 'E', 'L', 'F'}:
			candidates[FormatELF] = true
		case [4]byte{0xfe, 0xed, 0xfa, 0xce}, [4]byte{0xce, 0xfa, 0xed, 0xfe}, [4]byte{0xfe, 0xed, 0xfa, 0xcf}, [4]byte{0xcf, 0xfa, 0xed, 0xfe}, [4]byte{0xca, 0xfe, 0xba, 0xbe}:
			candidates[FormatMachO] = true
		}
	}
	if bytes.Contains(prefix, []byte("%PDF-")) {
		candidates[FormatPDF] = true
	}
	if bytes.HasPrefix(prefix, []byte("\x89PNG\r\n\x1a\n")) {
		candidates[FormatPNG] = true
	}
	if bytes.HasPrefix(prefix, []byte("\xff\xd8\xff")) {
		candidates[FormatJPEG] = true
	}
	if bytes.HasPrefix(prefix, []byte("GIF87a")) || bytes.HasPrefix(prefix, []byte("GIF89a")) {
		candidates[FormatGIF] = true
	}
	if bytes.HasPrefix(prefix, []byte("MZ")) {
		candidates[FormatPE] = true
	}
	if len(prefix) >= 4 && string(prefix[:3]) == "EVF" {
		candidates[FormatEWF] = true
	}
	return candidates
}
