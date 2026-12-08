// Package hostsecurity defines the policy of the in-process WebView asset handler.
package hostsecurity

import (
	"mime"
	"net/http"
)

const (
	Host       = "wails.localhost"
	Origin     = "http://" + Host
	MaxIPCBody = 512 * 1024
)

const contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Assets wraps both the bundled file server and Wails' runtime endpoint.
func Assets(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := w.Header()
		headers.Set("Content-Security-Policy", contentPolicy)
		headers.Set("X-Content-Type-Options", "nosniff")
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("Cache-Control", "no-store")

		if r.Host != Host || r.URL.RawQuery != "" {
			http.Error(w, "Request denied.", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/wails/runtime" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "Request denied.", http.StatusMethodNotAllowed)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// The Windows WebView interceptor can omit Fetch Metadata.
		// Always require the exact Origin and reject contradictory metadata.
		site := r.Header.Get("Sec-Fetch-Site")
		if r.Method != http.MethodPost || r.Header.Get("Origin") != Origin ||
			(site != "" && site != "same-origin") {
			http.Error(w, "Request denied.", http.StatusForbidden)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || r.Header.Get("X-Wails-Chunk-Id") != "" {
			http.Error(w, "Unsupported request.", http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength > MaxIPCBody {
			http.Error(w, "Request exceeds the desktop limit.", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxIPCBody)
		next.ServeHTTP(w, r)
	})
}
