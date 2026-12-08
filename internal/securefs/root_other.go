//go:build !windows

package securefs

type Root struct{}

func OpenRoot(string) (*Root, error)                     { return nil, ErrUnsupportedPlatform }
func (*Root) Close() error                               { return nil }
func (*Root) ReadDir(string, uint64) ([]DirEntry, error) { return nil, ErrUnsupportedPlatform }
func (*Root) Classify(string) (EntryKind, error)         { return EntryOther, ErrUnsupportedPlatform }
func (*Root) CheckDirectory(string) error                { return ErrUnsupportedPlatform }
func (*Root) Capture(string, uint64) (CapturedFile, error) {
	return CapturedFile{}, ErrUnsupportedPlatform
}
func (*Root) ReadOutsideFile(string, uint64) ([]byte, error) { return nil, ErrUnsupportedPlatform }
func (*Root) RootIdentity() (Identity, error)                { return Identity{}, ErrUnsupportedPlatform }
func (*Root) Metadata(string) (Fingerprint, error)           { return Fingerprint{}, ErrUnsupportedPlatform }
func (*Root) WriteOutsideNewFile(string, []byte) error       { return ErrUnsupportedPlatform }
