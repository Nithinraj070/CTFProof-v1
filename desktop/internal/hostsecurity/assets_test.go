package hostsecurity

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAssetBoundary(t *testing.T) {
	for _, tc := range []struct {
		title, method, url, origin, site, chunk string
		n                                       int
		code                                    int
	}{
		{"asset", "GET", Origin + "/", "", "none", "", 0, 200},
		{"runtime", "POST", Origin + "/wails/runtime", Origin, "same-origin", "", 3, 200},
		{"runtime-without-fetch-metadata", "POST", Origin + "/wails/runtime", Origin, "", "", 3, 200},
		{"contradictory-fetch-metadata", "POST", Origin + "/wails/runtime", Origin, "cross-site", "", 3, 403},
		{"foreign-host", "GET", Origin + ".example/", "", "none", "", 0, 403},
		{"foreign-origin", "POST", Origin + "/wails/runtime", "https://example.test", "cross-site", "", 3, 403},
		{"missing-origin", "POST", Origin + "/wails/runtime", "", "", "", 3, 403},
		{"query", "GET", Origin + "/?x=a", "", "none", "", 0, 403},
		{"no-query-in-runtime", "POST", Origin + "/wails/runtime?args=a", Origin, "same-origin", "", 3, 403},
		{"no-get-runtime", "GET", Origin + "/wails/runtime", Origin, "same-origin", "", 0, 403},
		{"no-chunking", "POST", Origin + "/wails/runtime", Origin, "same-origin", "sample", 3, 415},
		{"oversize", "POST", Origin + "/wails/runtime", Origin, "same-origin", "", MaxIPCBody + 1, 413},
	} {
		t.Run(tc.title, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.url, bytes.NewReader(make([]byte, tc.n)))
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Sec-Fetch-Site", tc.site)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Wails-Chunk-Id", tc.chunk)
			w := httptest.NewRecorder()
			Assets(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				rw.WriteHeader(http.StatusOK)
			})).ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("got %d, want %d", w.Code, tc.code)
			}
			if w.Header().Get("Content-Security-Policy") != contentPolicy || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("request missed asset hardening headers")
			}
		})
	}
}

func TestStreamingRuntimeRequestBound(t *testing.T) {
	r := httptest.NewRequest("POST", Origin+"/wails/runtime", bytes.NewReader(make([]byte, MaxIPCBody+1)))
	r.ContentLength = -1
	r.Header.Set("Origin", Origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	var downstream bool
	Assets(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstream = true
		n, err := io.Copy(io.Discard, r.Body)
		if n != MaxIPCBody || err == nil {
			t.Fatalf("body boundary not enforced: %d, %v", n, err)
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
	if !downstream {
		t.Fatal("streaming body was not checked")
	}
}
