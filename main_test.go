package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeLink(t *testing.T) {
	hash := strings.Repeat("a", 40)
	tests := []struct{ input, want string }{
		{hash, "magnet:?xt=urn:btih:" + hash},
		{"magnet:?xt=urn:btih:" + hash, "magnet:?xt=urn:btih:" + hash},
		{"https://example.org/book.m4b", "https://example.org/book.m4b"},
		{"file:///etc/passwd", ""},
		{"https://example.org/book.mp3\n--dir=/tmp", ""},
		{"magnet:?xt=urn:btih:invalid", ""},
	}
	for _, tt := range tests {
		got, err := normalizeLink(tt.input)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("normalizeLink(%q) = %q, %v; want %q", tt.input, got, err, tt.want)
		}
	}
}

func TestJobFolderStaysInsideDownloadRoot(t *testing.T) {
	root := t.TempDir()
	name := jobFolder(root, "../../elsewhere", "https://example.org/book.mp3")
	if filepath.Dir(name) != root {
		t.Fatal("download directory escaped its root")
	}
	if name != jobFolder(root, "../../elsewhere", "https://example.org/book.mp3") {
		t.Fatal("retry should use the same folder")
	}
}

func TestOpaqueOriginCanPairButActionsRequireCSRF(t *testing.T) {
	r := &Receiver{host: "192.0.2.10:45629", session: "test-session", csrf: "test-csrf", state: State{PIN: "12345678"}}
	submit := func(origin string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://"+r.host+"/", strings.NewReader(form.Encode()))
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		r.handle(res, req)
		return res
	}
	login := submit("null", url.Values{"pin": {"12345678"}}, nil)
	if login.Code != http.StatusSeeOther || len(login.Result().Cookies()) != 1 {
		t.Fatalf("opaque-origin pairing rejected: %d", login.Code)
	}
	cookie := login.Result().Cookies()[0]
	if res := submit("null", url.Values{"action": {"cancel"}}, cookie); res.Code != http.StatusForbidden {
		t.Fatal("action without CSRF token accepted")
	}
	if res := submit("https://other.invalid", url.Values{"action": {"cancel"}, "csrf": {r.csrf}}, cookie); res.Code != http.StatusForbidden {
		t.Fatal("foreign-origin action accepted")
	}
	if res := submit("null", url.Values{"action": {"cancel"}, "csrf": {r.csrf}}, cookie); res.Code != http.StatusSeeOther {
		t.Fatalf("valid same-session action rejected: %d", res.Code)
	}
}
