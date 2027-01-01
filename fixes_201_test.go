package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// After a successful password check, gzip must keep Vary: Accept-Encoding and
// also send Vary: Authorization. Header.Get alone is not enough: a second Vary
// line would hide Accept-Encoding from Get.
func Test201ProtectedGzipKeepsVary(t *testing.T) {
	e := setup(t, nil)
	req := httptest.NewRequest(http.MethodGet, "http://st.local/admin/logo.png", nil)
	req.Host = "st.local"
	req.RemoteAddr = "127.0.0.1:5555"
	for k, v := range basic("u", "pw-test") {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d %q", w.Code, w.Body.String())
	}
	vary := strings.Join(w.Header().Values("Vary"), ", ")
	if !strings.Contains(vary, "Accept-Encoding") || !strings.Contains(vary, "Authorization") {
		t.Fatalf("Vary %q", vary)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("Cache-Control %q", cc)
	}
}
