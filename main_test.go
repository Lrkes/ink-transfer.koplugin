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
	withTrackers := appendFallbackTrackers("magnet:?xt=urn:btih:" + hash)
	customTracker := "magnet:?xt=urn:btih:" + hash + "&tr=https%3A%2F%2Fcustom.example%2Fannounce"
	tests := []struct{ input, want string }{
		{hash, withTrackers},
		{"magnet:?xt=urn:btih:" + hash, withTrackers},
		{customTracker, customTracker},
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
	if !strings.Contains(withTrackers, "tr=https%3A%2F%2F") || !strings.Contains(withTrackers, "tr=udp%3A%2F%2F") {
		t.Fatalf("expected fallback HTTP/HTTPS and UDP trackers on bare info hash, got %q", withTrackers)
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
	r := &Receiver{host: "192.0.2.10:45629", session: "test-session", csrf: "test-csrf", state: State{PIN: "1234"}}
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
	login := submit("null", url.Values{"pin": {"1234"}}, nil)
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
	if res := submit("null", url.Values{"action": {"retry"}}, cookie); res.Code != http.StatusForbidden {
		t.Fatal("retry without CSRF token accepted")
	}
	if res := submit("null", url.Values{"action": {"retry"}, "csrf": {r.csrf}}, cookie); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "No previous download to resume.") {
		t.Fatalf("expected helpful retry alert with no previous job, got %d", res.Code)
	}
}

func TestParseAriaLineFeedbackAndRedaction(t *testing.T) {
	s := State{Phase: "starting", Percent: -1, Message: "Starting BitTorrent engine — searching for peers…"}
	var lastErr string

	if !parseAriaLine("[#e24b8b 0B/0B CN:0 SD:0 DL:0B]", true, &s, &lastErr) {
		t.Fatal("expected magnet discovery line to be parsed")
	}
	if s.Phase != "metadata" || s.Peers != "0 peers (0 seeders)" || s.Percent != -1 {
		t.Fatalf("unexpected metadata state: %+v", s)
	}

	if !parseAriaLine("FILE: [METADATA]sample-book", true, &s, &lastErr) {
		t.Fatal("expected FILE metadata line to be parsed")
	}
	if s.Filename != "Torrent metadata" {
		t.Fatalf("unexpected filename: %q", s.Filename)
	}

	if !parseAriaLine("[#e24b8b 12.4MiB/140MiB(8%) CN:4 SD:2 DL:1.2MiB ETA:1m45s]", true, &s, &lastErr) {
		t.Fatal("expected active transfer line to be parsed")
	}
	if s.Phase != "downloading" || s.Progress != "8%" || s.Percent != 8 || s.Transferred != "12.4MiB / 140MiB" || s.Speed != "1.2MiB/s" || s.ETA != "1m45s" || s.Peers != "4 peers (2 seeders)" {
		t.Fatalf("unexpected downloading state: %+v", s)
	}

	if !parseAriaLine("FILE: /mnt/us/Audiobooks/Book-12345/chapter01.m4b", true, &s, &lastErr) {
		t.Fatal("expected FILE path line to be parsed")
	}
	if s.Filename != "chapter01.m4b" {
		t.Fatalf("expected basename filename, got %q", s.Filename)
	}

	if !parseAriaLine("12/22 22:30:01 [ERROR] CUID#7 - Download aborted. URI=https://secret.example/token=abc123", false, &s, &lastErr) {
		t.Fatal("expected ERROR line to be parsed")
	}
	if strings.Contains(lastErr, "secret.example") || strings.Contains(lastErr, "token=abc123") {
		t.Fatalf("secret URL was not redacted from error: %q", lastErr)
	}
	if !strings.Contains(lastErr, "[link]") {
		t.Fatalf("expected [link] redaction marker, got %q", lastErr)
	}
}

func TestParseAriaLineChunkedHTTP(t *testing.T) {
	s := State{Phase: "starting", Percent: -1}
	var lastErr string
	if !parseAriaLine("[#a1b2c3 5.2MiB/0B CN:1 DL:320KiB]", false, &s, &lastErr) {
		t.Fatal("expected chunked HTTP line to be parsed")
	}
	if s.Phase != "downloading" || s.Percent != -1 || s.Transferred != "5.2MiB" || s.Speed != "320KiB/s" || s.Peers != "1 connection(s)" {
		t.Fatalf("unexpected chunked HTTP state: %+v", s)
	}
}

func TestAria2ArgsIncludeDHTBootstrap(t *testing.T) {
	r := &Receiver{stateDir: "/tmp/state", ca: "/tmp/ca.crt"}
	args := r.aria2Args("/tmp/out")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--disable-ipv6=true",
		"--dht-entry-point=router.bittorrent.com:6881",
		"--bt-max-peers=55",
		"--bt-request-peer-speed-limit=512K",
		"--max-overall-upload-limit=128K",
		"--max-connection-per-server=8",
		"--split=8",
		"--disk-cache=16M",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %s in aria2 args, got: %s", want, joined)
		}
	}
}
