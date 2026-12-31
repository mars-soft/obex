package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedAssetsServed(t *testing.T) {
	h := Handler()
	for _, path := range []string{"/", "/style.css", "/app.js", "/mars-mark.png", "/favicon.png", "/apple-touch-icon.png"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d want 200", path, rec.Code)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("GET %s returned empty body", path)
		}
		if path == "/" {
			body := rec.Body.String()
			if !strings.Contains(body, `data-profile="pqc-evict-2026"`) || !strings.Contains(body, "Evict RSA+ECC") {
				t.Fatalf("index.html missing pqc-evict-2026 profile tab")
			}
		}
		if path == "/app.js" {
			body := rec.Body.String()
			for _, want := range []string{`"ml-dsa-65"`, `"age-x25519-pq"`, `"dh-deprecated"`, `"ec-pairing"`, `"ecdh-p256"`, `"sntrup761x25519-sha512@openssh.com"`} {
				if !strings.Contains(body, want) {
					t.Fatalf("app.js missing algorithm label %s", want)
				}
			}
		}
	}
}
