// Package limits holds trusted, non-configurable limits for the first release
// validation profile. Repository data cannot change these values.
package limits

import "time"

const (
	MaxFiles                         = 1000
	MaxDirectories                   = 1000
	MaxTreeEntries                   = 1000
	MaxFileBytes              uint64 = 16 << 20
	MaxSourceBytes            uint64 = 64 << 20
	MaxTextBytes              uint64 = 16 << 20
	MaxPathDepth                     = 32
	MaxPathBytes                     = 240
	MaxManifestBytes                 = 64 << 10
	MaxYAMLDepth                     = 32
	MaxYAMLNodes                     = 10_000
	MaxYAMLAnchors                   = 0
	MaxYAMLAliases                   = 0
	WorkerMemoryBytes                = 128 << 20
	ArchiveWorkerMemoryBytes         = 256 << 20
	MaxArchiveCount                  = 16
	MaxArchiveEntries                = 1000
	MaxArchiveExpansionRatio         = 100
	ArchiveInflateBufferBytes        = 32 << 10
)

const (
	MaxArchiveInputBytes       uint64 = 16 << 20
	MaxTotalArchiveInputBytes  uint64 = 64 << 20
	MaxArchiveEntryOutputBytes uint64 = 16 << 20
	MaxTotalArchiveOutputBytes uint64 = 64 << 20
	MaxArchiveDirectoryBytes   uint64 = 1 << 20
)

const (
	OperationDeadline = 60 * time.Second
	WorkerCPUTime     = 60 * time.Second
)
