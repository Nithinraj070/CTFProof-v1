//go:build windows && !server

package main

import (
	"embed"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"ctfproof.local/ctfproof/desktop/internal/hostsecurity"
	"ctfproof.local/ctfproof/desktop/internal/workspace"
	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/workerjob"
	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"
)

const (
	title = "CTFProof Desktop"
	docs  = "https://nithinraj070.github.io/CTFProof-v1/quick-start/"
)

//go:embed all:frontend/dist
var embedded embed.FS

//go:embed icon.png
var icon []byte

func main() {
	// The shared engine re-executes the current program under its existing
	// Job Object limits. Worker invocations never construct a WebView.
	if code, handled := runWorker(os.Getenv(workerjob.Env), os.Stdin, os.Stdout); handled {
		os.Exit(code)
	}
	if err := runDesktop(); err != nil {
		text := "CTFProof Desktop could not start. Check that the Microsoft Edge WebView2 Runtime is installed."
		_, _ = fmt.Fprintln(os.Stderr, text)
		showError(text)
		os.Exit(1)
	}
}

func runWorker(mode string, in io.Reader, out io.Writer) (int, bool) {
	switch mode {
	case "manifest-v1":
		return manifest.WorkerMain(in, out), true
	case "archive-v1":
		return archive.WorkerMain(in, out), true
	case exposure.WorkerMode:
		return exposure.WorkerMain(in, out), true
	default:
		return 0, false
	}
}

func runDesktop() error {
	files, err := fs.Sub(embedded, "frontend/dist")
	if err != nil {
		return err
	}
	if _, err := fs.Stat(files, "index.html"); err != nil {
		return err
	}
	// A production host must not pick up an inherited development proxy,
	// browser path, debugging port or extension argument.
	for _, key := range []string{
		"FRONTEND_DEVSERVER_URL",
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
		"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
		"WEBVIEW2_USER_DATA_FOLDER",
		"WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
		"WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
	} {
		if err := os.Unsetenv(key); err != nil {
			return err
		}
	}
	profile, err := temporaryProfile()
	if err != nil {
		return err
	}
	defer profile.close()

	var app *application.App
	var window application.Window
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := workspace.New(workspace.Dialogs{
		SelectFolder: func() (string, error) {
			return app.Dialog.OpenFile().AttachToWindow(window).
				SetTitle("Select a challenge directory").CanChooseFiles(false).
				CanChooseDirectories(true).CanCreateDirectories(false).ShowHiddenFiles(true).
				PromptForSingleSelection()
		},
		OpenPolicy: func() (string, error) {
			return app.Dialog.OpenFile().AttachToWindow(window).
				SetTitle("Open an owner policy outside the challenge").CanChooseFiles(true).
				CanChooseDirectories(false).AddFilter("YAML owner policy", "*.yml;*.yaml").
				PromptForSingleSelection()
		},
		SavePolicy: func() (string, error) {
			return app.Dialog.SaveFile().AttachToWindow(window).
				SetMessage("Save a new owner policy outside the challenge. This file contains the declared flags.").
				SetFilename("release-policy.yml").AddFilter("YAML owner policy", "*.yml;*.yaml").
				PromptForSingleSelection()
		},
		SaveReport: func() (string, error) {
			return app.Dialog.SaveFile().AttachToWindow(window).
				SetMessage("Save a new redacted validation report outside the challenge.").
				SetFilename("ctfproof-validation.json").AddFilter("JSON validation report", "*.json").
				PromptForSingleSelection()
		},
		OpenDocs: func() error { return app.Browser.OpenURL(docs) },
	})
	app = application.New(application.Options{
		Name:        title,
		Description: "Local Windows review of CTF challenge release material",
		Logger:      logger,
		Icon:        icon,
		Assets: application.AssetOptions{
			Handler:        application.BundledAssetFileServer(files),
			Middleware:     hostsecurity.Assets,
			DisableLogging: true,
		},
		Transport: application.NewHTTPTransport(application.HTTPTransportWithLogger(logger)),
		Windows: application.WindowsOptions{
			WebviewUserDataPath: profile.path,
			AdditionalBrowserArgs: []string{
				"--disable-background-networking",
				"--disable-breakpad",
				"--disable-crash-reporter",
				"--disable-sync",
				"--no-proxy-server",
				"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE wails.localhost",
			},
		},
		Services:     []application.Service{application.NewService(service)},
		OnShutdown:   func() { service.Reset() },
		PanicHandler: func(*application.PanicDetails) { showError("An unexpected desktop error occurred.") },
	})
	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:                       "main",
		Title:                      title,
		Width:                      1150,
		Height:                     750,
		MinWidth:                   500,
		MinHeight:                  340,
		URL:                        hostsecurity.Origin + "/",
		BackgroundColour:           application.NewRGBA(25, 28, 25, 255),
		DefaultContextMenuDisabled: true,
		Windows: application.WindowsWindow{
			Theme:       application.Dark,
			Permissions: denyWebPermissions(),
		},
	})
	return app.Run()
}

func denyWebPermissions() map[application.CoreWebView2PermissionKind]application.CoreWebView2PermissionState {
	access := make(map[application.CoreWebView2PermissionKind]application.CoreWebView2PermissionState)
	for permission := application.CoreWebView2PermissionKindUnknownPermission; permission <= application.CoreWebView2PermissionKindClipboardRead; permission++ {
		access[permission] = application.CoreWebView2PermissionStateDeny
	}
	return access
}

type profileDir struct {
	path    string
	parent  string
	initial os.FileInfo
}

func temporaryProfile() (profileDir, error) {
	parent, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return profileDir{}, err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return profileDir{}, err
	}
	path, err := os.MkdirTemp(parent, "CTFProof-Desktop-")
	if err != nil {
		return profileDir{}, err
	}
	handle, err := os.Open(path)
	if err != nil {
		return profileDir{}, err
	}
	initial, statErr := handle.Stat()
	closeErr := handle.Close()
	if statErr != nil {
		return profileDir{}, statErr
	}
	if closeErr != nil {
		return profileDir{}, closeErr
	}
	return profileDir{path: path, parent: parent, initial: initial}, nil
}

func (p profileDir) close() {
	parent, err := filepath.EvalSymlinks(filepath.Dir(p.path))
	if err != nil || !strings.EqualFold(parent, p.parent) ||
		!strings.HasPrefix(filepath.Base(p.path), "CTFProof-Desktop-") {
		return
	}
	info, err := os.Lstat(p.path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	root, err := os.OpenRoot(p.path)
	if err != nil {
		return
	}
	// Remove children through the retained root only after checking the
	// directory identity. Locked Chromium files can survive clean shutdown.
	if pinned, err := root.Stat("."); err == nil && os.SameFile(pinned, p.initial) {
		if entries, err := fs.ReadDir(root.FS(), "."); err == nil {
			for _, entry := range entries {
				_ = root.RemoveAll(entry.Name())
			}
		}
	}
	_ = root.Close()
	if current, err := os.Lstat(p.path); err == nil && current.IsDir() &&
		current.Mode()&os.ModeSymlink == 0 && os.SameFile(current, p.initial) {
		_ = os.Remove(p.path)
	}
}

func showError(message string) {
	msg, _ := windows.UTF16PtrFromString(message)
	caption, _ := windows.UTF16PtrFromString(title)
	_, _ = windows.MessageBox(0, msg, caption, windows.MB_OK|windows.MB_ICONERROR)
}
