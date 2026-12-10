//go:build windows

package parserworker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const appContainerProfilePrefix = "ctfproof-parser-worker-"

var (
	errProfileExists = errors.New("AppContainer profile name already exists")
	errProfileClosed = errors.New("AppContainer profile manager is closed")
	errProfileInUse  = errors.New("AppContainer profile still has active leases")

	userenvDLL                        = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile     = userenvDLL.NewProc("CreateAppContainerProfile")
	procDeriveAppContainerSidFromName = userenvDLL.NewProc("DeriveAppContainerSidFromAppContainerName")
	procDeleteAppContainerProfile     = userenvDLL.NewProc("DeleteAppContainerProfile")
)

// appContainerProfileManager reuses only profiles that this manager created.
// A profile found by name outside this process is never adopted or deleted.
type appContainerProfileManager struct {
	mu      sync.Mutex
	name    string
	sid     *windows.SID
	leases  uint32
	owned   bool
	deleted bool
	closed  bool
}

type appContainerProfileLease struct {
	manager *appContainerProfileManager
	Name    string
	SID     *windows.SID
	once    sync.Once
	err     error
}

func newAppContainerProfileManager() *appContainerProfileManager {
	return &appContainerProfileManager{}
}

func (m *appContainerProfileManager) Acquire() (*appContainerProfileLease, error) {
	if m == nil {
		return nil, ErrInvalidLaunchConfig
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errProfileClosed
	}
	if m.sid == nil {
		if err := m.createOwnedProfileLocked(); err != nil {
			return nil, err
		}
	}
	m.leases++
	return &appContainerProfileLease{manager: m, Name: m.name, SID: m.sid}, nil
}

func (m *appContainerProfileManager) createOwnedProfileLocked() error {
	for attempt := 0; attempt < 8; attempt++ {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return errors.New("create AppContainer profile nonce")
		}
		name := appContainerProfilePrefix + hex.EncodeToString(nonce[:])
		sid, err := createAppContainerProfile(name)
		if errors.Is(err, errProfileExists) {
			continue
		}
		if err != nil {
			return err
		}
		derived, err := deriveAppContainerSID(name)
		if err != nil {
			deleteErr := deleteAppContainerProfile(name)
			if deleteErr != nil && !errors.Is(deleteErr, errProfileMissing) {
				m.name, m.sid, m.owned = name, sid, true
				return errors.Join(fmt.Errorf("derive AppContainer SID: %w", err), fmt.Errorf("delete newly created AppContainer profile: %w", deleteErr))
			}
			freeErr := windows.FreeSid(sid)
			return errors.Join(fmt.Errorf("derive AppContainer SID: %w", err), freeErr)
		}
		equal := sid.String() == derived.String()
		freeDerivedErr := windows.FreeSid(derived)
		if freeDerivedErr != nil {
			deleteErr := deleteAppContainerProfile(name)
			if deleteErr != nil && !errors.Is(deleteErr, errProfileMissing) {
				m.name, m.sid, m.owned = name, sid, true
				return errors.Join(fmt.Errorf("free independently derived AppContainer SID: %w", freeDerivedErr), fmt.Errorf("profile cleanup after SID verification failed: %w", deleteErr))
			}
			freeErr := windows.FreeSid(sid)
			return errors.Join(fmt.Errorf("free independently derived AppContainer SID: %w", freeDerivedErr), freeErr)
		}
		if !equal {
			deleteErr := deleteAppContainerProfile(name)
			if deleteErr != nil && !errors.Is(deleteErr, errProfileMissing) {
				m.name, m.sid, m.owned = name, sid, true
				return errors.Join(errors.New("created AppContainer profile SID did not match independent derivation"), fmt.Errorf("delete mismatched AppContainer profile: %w", deleteErr))
			}
			freeErr := windows.FreeSid(sid)
			return errors.Join(errors.New("created AppContainer profile SID did not match independent derivation"), freeErr)
		}
		m.name, m.sid, m.owned = name, sid, true
		return nil
	}
	return errors.New("could not allocate a unique CTFProof AppContainer profile name")
}

func (l *appContainerProfileLease) Release() error {
	if l == nil || l.manager == nil {
		return ErrInvalidLaunchConfig
	}
	l.once.Do(func() {
		l.manager.mu.Lock()
		defer l.manager.mu.Unlock()
		if l.manager.leases == 0 {
			l.err = ErrInvalidLaunchConfig
			return
		}
		l.manager.leases--
	})
	return l.err
}

// Close deletes only the exact profile created by this manager. It refuses to
// close while any launch still holds a lease and verifies the mapping is gone.
func (m *appContainerProfileManager) Close() error {
	if m == nil {
		return ErrInvalidLaunchConfig
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.leases != 0 {
		return errProfileInUse
	}
	if m.owned {
		if !m.deleted {
			deleteErr := deleteAppContainerProfile(m.name)
			if deleteErr != nil && !errors.Is(deleteErr, errProfileMissing) {
				return deleteErr
			}
			exists, err := appContainerProfileMappingExists(m.sid)
			if err != nil {
				return fmt.Errorf("verify deleted AppContainer profile mapping: %w", err)
			}
			if exists {
				return errors.New("AppContainer profile mapping still exists after deletion")
			}
			m.deleted = true
		}
		if m.sid != nil {
			if err := windows.FreeSid(m.sid); err != nil {
				return fmt.Errorf("free owned AppContainer SID: %w", err)
			}
			m.sid = nil
		}
	}
	m.closed = true
	return nil
}

var errProfileMissing = errors.New("AppContainer profile does not exist")

func appContainerProfileMappingExists(sid *windows.SID) (bool, error) {
	if sid == nil {
		return false, ErrInvalidLaunchConfig
	}
	keyPath, err := windows.UTF16PtrFromString(`Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\` + sid.String())
	if err != nil {
		return false, err
	}
	var key windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, keyPath, 0, windows.KEY_QUERY_VALUE, &key); err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return false, nil
		}
		return false, err
	}
	if err := windows.RegCloseKey(key); err != nil {
		return false, err
	}
	return true, nil
}

func createAppContainerProfile(name string) (*windows.SID, error) {
	if !validProfileName(name) {
		return nil, ErrInvalidLaunchConfig
	}
	if err := userenvDLL.Load(); err != nil {
		return nil, errors.New("AppContainer profile API unavailable")
	}
	containerName, _ := windows.UTF16PtrFromString(name)
	displayName, _ := windows.UTF16PtrFromString("CTFProof parser worker")
	description, _ := windows.UTF16PtrFromString("Ephemeral CTFProof parser worker profile")
	var sid *windows.SID
	hresult, _, _ := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(containerName)), uintptr(unsafe.Pointer(displayName)), uintptr(unsafe.Pointer(description)),
		0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(hresult) == 0x800700B7 { // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
		return nil, errProfileExists
	}
	if int32(hresult) < 0 {
		return nil, fmt.Errorf("CreateAppContainerProfile failed with HRESULT 0x%08X", uint32(hresult))
	}
	if sid == nil {
		return nil, errors.New("CreateAppContainerProfile returned no package SID")
	}
	return sid, nil
}

func deriveAppContainerSID(name string) (*windows.SID, error) {
	if !validProfileName(name) {
		return nil, ErrInvalidLaunchConfig
	}
	if err := userenvDLL.Load(); err != nil {
		return nil, errors.New("AppContainer profile API unavailable")
	}
	containerName, _ := windows.UTF16PtrFromString(name)
	var sid *windows.SID
	hresult, _, _ := procDeriveAppContainerSidFromName.Call(uintptr(unsafe.Pointer(containerName)), uintptr(unsafe.Pointer(&sid)))
	if uint32(hresult) == 0x80070490 { // HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
		return nil, errProfileMissing
	}
	if int32(hresult) < 0 {
		return nil, fmt.Errorf("DeriveAppContainerSidFromAppContainerName failed with HRESULT 0x%08X", uint32(hresult))
	}
	if sid == nil {
		return nil, errors.New("AppContainer SID derivation returned no SID")
	}
	return sid, nil
}

func deleteAppContainerProfile(name string) error {
	if !validProfileName(name) {
		return ErrInvalidLaunchConfig
	}
	if err := userenvDLL.Load(); err != nil {
		return errors.New("AppContainer profile API unavailable")
	}
	containerName, _ := windows.UTF16PtrFromString(name)
	hresult, _, _ := procDeleteAppContainerProfile.Call(uintptr(unsafe.Pointer(containerName)))
	if uint32(hresult) == 0x80070490 {
		return errProfileMissing
	}
	if int32(hresult) < 0 {
		return fmt.Errorf("DeleteAppContainerProfile failed with HRESULT 0x%08X", uint32(hresult))
	}
	return nil
}

func validProfileName(name string) bool {
	return strings.HasPrefix(name, appContainerProfilePrefix) && len(name) == len(appContainerProfilePrefix)+32 &&
		len(strings.Trim(name[len(appContainerProfilePrefix):], "0123456789abcdef")) == 0
}
