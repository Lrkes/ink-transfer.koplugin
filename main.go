package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const reserveBytes = 100 * 1024 * 1024

var infoHash = regexp.MustCompile(`(?i)^(?:[0-9a-f]{40}|[a-z2-7]{32})$`)
var unsafeLabel = regexp.MustCompile(`[^a-zA-Z0-9 _.-]+`)
var summaryLine = regexp.MustCompile(`^\[#[0-9a-fA-F]+\s+([^\s\]]+)(?:\s+([^\]]+))?\]$`)
var sizeProgress = regexp.MustCompile(`^([^/]+)/([^(]+)(?:\(([0-9]{1,3})%\))?$`)
var ariaLogPrefix = regexp.MustCompile(`^\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(NOTICE|WARN|ERROR)\]\s*`)
var secretLink = regexp.MustCompile(`(?i)(?:https?://|magnet:\?)[^\s"'<>]+`)

// State is shared with the KOReader menu on the local filesystem only.
type State struct {
	PID         int      `json:"pid"`
	URL         string   `json:"url,omitempty"`
	PIN         string   `json:"pin,omitempty"`
	Phase       string   `json:"phase,omitempty"`
	Message     string   `json:"message"`
	Progress    string   `json:"progress,omitempty"`
	Percent     int      `json:"percent"`
	Transferred string   `json:"transferred,omitempty"`
	Speed       string   `json:"speed,omitempty"`
	ETA         string   `json:"eta,omitempty"`
	Peers       string   `json:"peers,omitempty"`
	Filename    string   `json:"filename,omitempty"`
	Folder      string   `json:"folder,omitempty"`
	StartedAt   int64    `json:"started_at,omitempty"`
	UpdatedAt   int64    `json:"updated_at,omitempty"`
	Events      []string `json:"events,omitempty"`
	Active      bool     `json:"active"`
}

type Receiver struct {
	stateDir, downloadDir, aria2, ca string
	host, session, csrf              string
	mu                               sync.Mutex
	state                            State
	lastLink, lastLabel              string
	lastUse                          time.Time
	failedLogins                     int
	blockedUntil                     time.Time
	cancel                           context.CancelFunc
	jobDone                          chan struct{}
}

var defaultPublicTrackers = []string{
	"udp://tracker.opentrackr.org:1337/announce",
	"http://tracker.opentrackr.org:1337/announce",
	"https://tracker.tamersunion.org:443/announce",
	"udp://open.stealth.si:80/announce",
	"udp://tracker.torrent.eu.org:451/announce",
	"udp://exodus.desync.com:6969/announce",
}

func appendFallbackTrackers(magnet string) string {
	u, err := url.Parse(magnet)
	if err != nil {
		return magnet
	}
	if len(u.Query()["tr"]) > 0 {
		return magnet
	}
	var b strings.Builder
	b.WriteString(magnet)
	for _, tr := range defaultPublicTrackers {
		b.WriteString("&tr=")
		b.WriteString(url.QueryEscape(tr))
	}
	return b.String()
}

func normalizeLink(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 12000 || strings.ContainsAny(s, "\r\n\t\x00 ") {
		return "", errors.New("Enter one complete, unbroken link or info hash.")
	}
	if infoHash.MatchString(s) {
		return appendFallbackTrackers("magnet:?xt=urn:btih:" + strings.ToLower(s)), nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("Invalid link.")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Hostname() == "" || u.User != nil {
			return "", errors.New("The URL must host a downloadable file and must not contain credentials.")
		}
		return s, nil
	case "magnet":
		for _, xt := range u.Query()["xt"] {
			if strings.HasPrefix(strings.ToLower(xt), "urn:btih:") && infoHash.MatchString(xt[len("urn:btih:"):]) {
				return appendFallbackTrackers(s), nil
			}
		}
		return "", errors.New("The magnet link needs a valid BitTorrent v1 info hash.")
	default:
		return "", errors.New("Use an HTTP(S) download URL, a magnet link, or a BitTorrent v1 info hash.")
	}
}

func jobFolder(root, label, link string) string {
	label = strings.Trim(unsafeLabel.ReplaceAllString(label, "-"), " .-")
	if len(label) > 64 {
		label = strings.Trim(label[:64], " .-")
	}
	if label == "" {
		label = "Audiobook"
	}
	digest := sha256.Sum256([]byte(link))
	return filepath.Join(root, label+"-"+hex.EncodeToString(digest[:5]))
}

func freeBytes(dir string) uint64 {
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) != nil {
		return 0
	}
	return uint64(s.Bavail) * uint64(s.Bsize)
}

func chooseAddress() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var fallback string
	for _, nic := range interfaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err != nil || ip.To4() == nil || !ip.IsPrivate() {
				continue
			}
			name := strings.ToLower(nic.Name)
			if strings.HasPrefix(name, "wl") || strings.Contains(name, "wlan") || strings.Contains(name, "mlan") {
				return ip.String(), nil
			}
			if !strings.Contains(name, "usb") && fallback == "" {
				fallback = ip.String()
			}
		}
	}
	if fallback == "" {
		return "", errors.New("No local Wi-Fi address found. Enable Wi-Fi and try again.")
	}
	return fallback, nil
}

func writeState(dir string, s State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "state.json.tmp")
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "state.json"))
}

func (r *Receiver) snapshot() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

func (r *Receiver) saveLocked() {
	_ = writeState(r.stateDir, r.state)
}

func sanitizeEventText(s string) string {
	s = strings.TrimSpace(secretLink.ReplaceAllString(s, "[link]"))
	if len(s) > 140 {
		s = s[:137] + "..."
	}
	return s
}

func appendEvent(events []string, msg string) []string {
	msg = sanitizeEventText(msg)
	if msg == "" {
		return events
	}
	entry := time.Now().Format("15:04:05") + " " + msg
	if len(events) > 0 && strings.HasSuffix(events[len(events)-1], " "+msg) {
		events[len(events)-1] = entry
		return events
	}
	events = append(events, entry)
	if len(events) > 8 {
		events = events[len(events)-8:]
	}
	return events
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 3; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGT"[exp])
}

func summarizeFolder(folder string) (int, int64) {
	var count int
	var total int64
	_ = filepath.Walk(folder, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || strings.HasSuffix(info.Name(), ".aria2") {
			return nil
		}
		count++
		total += info.Size()
		return nil
	})
	return count, total
}

func parseAriaLine(line string, isMagnet bool, s *State, lastErr *string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if m := summaryLine.FindStringSubmatch(trimmed); len(m) >= 2 {
		sm := sizeProgress.FindStringSubmatch(m[1])
		var doneSize, totalSize, pctStr string
		if len(sm) == 4 {
			doneSize, totalSize, pctStr = sm[1], sm[2], sm[3]
		}
		var cn, sd, dl, eta string
		if len(m) == 3 {
			for _, tok := range strings.Fields(m[2]) {
				switch {
				case strings.HasPrefix(tok, "CN:"):
					cn = strings.TrimPrefix(tok, "CN:")
				case strings.HasPrefix(tok, "SD:"):
					sd = strings.TrimPrefix(tok, "SD:")
				case strings.HasPrefix(tok, "DL:"):
					dl = strings.TrimPrefix(tok, "DL:")
				case strings.HasPrefix(tok, "ETA:"):
					eta = strings.TrimPrefix(tok, "ETA:")
				}
			}
		}
		if totalSize != "" && totalSize != "0B" {
			s.Transferred = doneSize + " / " + totalSize
		} else if doneSize != "" && doneSize != "0B" {
			s.Transferred = doneSize
		} else {
			s.Transferred = "0B"
		}
		if pctStr != "" {
			var pct int
			_, _ = fmt.Sscanf(pctStr, "%d", &pct)
			s.Percent = pct
			s.Progress = pctStr + "%"
		} else {
			s.Percent = -1
			s.Progress = ""
		}
		if dl != "" && dl != "0B" {
			s.Speed = dl + "/s"
		} else {
			s.Speed = "0B/s"
		}
		s.ETA = eta
		switch {
		case cn != "" && sd != "":
			s.Peers = fmt.Sprintf("%s peers (%s seeders)", cn, sd)
		case cn != "":
			if isMagnet {
				s.Peers = cn + " peers"
			} else {
				s.Peers = cn + " connection(s)"
			}
		}
		hasData := (doneSize != "" && doneSize != "0B") || (dl != "" && dl != "0B") || pctStr != ""
		switch {
		case s.Phase == "metadata" && !hasData:
			if cn != "" && cn != "0" {
				s.Message = "Connected to peers — fetching torrent metadata…"
			} else {
				s.Message = "Searching DHT & trackers for peers…"
			}
		case isMagnet && !hasData:
			s.Phase = "metadata"
			if cn != "" && cn != "0" {
				s.Message = "Connected to peers — fetching torrent metadata…"
			} else {
				s.Message = "Searching DHT & trackers for peers…"
			}
		case !hasData:
			s.Phase = "connecting"
			s.Message = "Connecting to server…"
		default:
			if s.Phase != "downloading" {
				s.Events = appendEvent(s.Events, "Transfer active.")
			}
			s.Phase = "downloading"
			s.Message = "Downloading…"
		}
		s.UpdatedAt = time.Now().Unix()
		return true
	}
	if strings.HasPrefix(trimmed, "FILE:") {
		fileVal := strings.TrimSpace(strings.TrimPrefix(trimmed, "FILE:"))
		if strings.Contains(fileVal, "[METADATA]") {
			if s.Phase != "metadata" {
				s.Events = appendEvent(s.Events, "Fetching torrent metadata from peers.")
			}
			s.Phase = "metadata"
			s.Filename = "Torrent metadata"
			if s.Message == "Starting download…" || s.Message == "Starting download engine…" {
				s.Message = "Searching DHT & trackers for peers…"
			}
		} else if fileVal != "" {
			base := filepath.Base(fileVal)
			if base != "" && base != "." && base != s.Filename {
				s.Filename = base
				s.Events = appendEvent(s.Events, "File: "+base)
			}
		}
		s.UpdatedAt = time.Now().Unix()
		return true
	}
	if m := ariaLogPrefix.FindStringSubmatchIndex(trimmed); m != nil {
		level := trimmed[m[2]:m[3]]
		rest := strings.TrimSpace(trimmed[m[1]:])
		if level == "ERROR" {
			clean := sanitizeEventText(rest)
			if clean != "" {
				*lastErr = clean
				s.Events = appendEvent(s.Events, "Error: "+clean)
				s.UpdatedAt = time.Now().Unix()
				return true
			}
		} else if level == "NOTICE" {
			switch {
			case strings.Contains(rest, "Download complete:") && strings.Contains(rest, "[METADATA]"):
				s.Phase = "connecting"
				s.Message = "Torrent metadata received — starting download…"
				s.Events = appendEvent(s.Events, "Torrent metadata received.")
				s.UpdatedAt = time.Now().Unix()
				return true
			case strings.Contains(rest, "Download complete:"):
				s.Events = appendEvent(s.Events, "File finished downloading.")
				s.UpdatedAt = time.Now().Unix()
				return true
			case strings.Contains(rest, "Downloading") && strings.Contains(rest, "item(s)"):
				s.Events = appendEvent(s.Events, rest)
				s.UpdatedAt = time.Now().Unix()
				return true
			}
		} else if level == "WARN" {
			s.Events = appendEvent(s.Events, "Warning: "+rest)
			s.UpdatedAt = time.Now().Unix()
			return true
		}
	}
	return false
}

func (r *Receiver) start(link, label string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Active {
		return errors.New("A download is already running. Wait for it or cancel it first.")
	}
	if freeBytes(r.downloadDir) < reserveBytes {
		return errors.New("The Kindle has less than 100 MB free.")
	}
	folder := jobFolder(r.downloadDir, label, link)
	if err := os.MkdirAll(folder, 0700); err != nil {
		return errors.New("Unable to create the audiobook folder.")
	}
	isMagnet := strings.HasPrefix(strings.ToLower(link), "magnet:")
	now := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.jobDone = make(chan struct{})
	r.lastLink = link
	r.lastLabel = label
	r.state.Active = true
	r.state.Phase = "starting"
	if isMagnet {
		r.state.Message = "Starting BitTorrent engine — searching for peers…"
	} else {
		r.state.Message = "Starting download — connecting to server…"
	}
	r.state.Progress = ""
	r.state.Percent = -1
	r.state.Transferred = ""
	r.state.Speed = ""
	r.state.ETA = ""
	r.state.Peers = ""
	r.state.Filename = ""
	r.state.Folder = filepath.Base(folder)
	r.state.StartedAt = now.Unix()
	r.state.UpdatedAt = now.Unix()
	if isMagnet {
		r.state.Events = appendEvent(nil, "Magnet queued; starting aria2 & DHT.")
	} else {
		r.state.Events = appendEvent(nil, "Download queued; starting aria2.")
	}
	r.lastUse = now
	r.saveLocked()
	go r.download(ctx, link, folder, isMagnet, r.jobDone)
	return nil
}

func (r *Receiver) aria2Args(folder string) []string {
	return []string{
		"--no-conf=true", "--dir=" + folder, "--input-file=-",
		"--ca-certificate=" + r.ca, "--check-certificate=true",
		"--disable-ipv6=true",
		"--continue=true", "--allow-overwrite=false", "--auto-file-renaming=false",
		"--file-allocation=none", "--disk-cache=16M", "--max-concurrent-downloads=1",
		"--max-connection-per-server=8", "--split=8", "--min-split-size=1M",
		"--connect-timeout=15", "--bt-tracker-connect-timeout=10", "--bt-tracker-timeout=10",
		"--seed-time=0", "--bt-max-peers=55", "--bt-request-peer-speed-limit=512K",
		"--max-overall-upload-limit=128K", "--enable-peer-exchange=true",
		"--bt-enable-lpd=false", "--bt-stop-timeout=300",
		"--enable-dht=true", "--dht-entry-point=router.bittorrent.com:6881",
		"--dht-file-path=" + filepath.Join(r.stateDir, "dht.dat"),
		"--enable-dht6=false", "--parameterized-uri=false",
		"--console-log-level=notice", "--summary-interval=2", "--show-console-readout=false", "--enable-color=false",
	}
}

func (r *Receiver) download(ctx context.Context, link, folder string, isMagnet bool, done chan struct{}) {
	defer close(done)
	cmd := exec.CommandContext(ctx, r.aria2, r.aria2Args(folder)...)
	cmd.Stdin = strings.NewReader(link + "\n")
	out, err := cmd.StdoutPipe()
	var lastErr string
	if err == nil {
		cmd.Stderr = cmd.Stdout
		err = cmd.Start()
	}
	if err == nil {
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), 256*1024)
		for scan.Scan() {
			line := scan.Text()
			r.mu.Lock()
			if parseAriaLine(line, isMagnet, &r.state, &lastErr) {
				r.saveLocked()
			}
			r.mu.Unlock()
		}
		err = cmd.Wait()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Active = false
	r.cancel = nil
	now := time.Now()
	r.lastUse = now
	r.state.UpdatedAt = now.Unix()
	switch {
	case ctx.Err() != nil:
		r.state.Phase = "stopped"
		r.state.Speed = ""
		r.state.ETA = ""
		r.state.Message = "Download stopped. Partial files are retained."
		r.state.Events = appendEvent(r.state.Events, "Stopped by user.")
	case err != nil:
		r.state.Phase = "error"
		r.state.Speed = ""
		r.state.ETA = ""
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch {
			case lastErr != "":
				r.state.Message = fmt.Sprintf("Download failed (code %d): %s", exit.ExitCode(), lastErr)
			case exit.ExitCode() == 7:
				r.state.Message = "Download timed out with no active peers (aria2 exit code 7). Try a link with active seeders/trackers or check Wi-Fi."
			default:
				r.state.Message = fmt.Sprintf("Download failed (aria2 exit code %d). Check the link, peers, and Wi-Fi.", exit.ExitCode())
			}
		} else {
			r.state.Message = "Could not start the download engine."
		}
		r.state.Events = appendEvent(r.state.Events, r.state.Message)
	default:
		r.state.Phase = "complete"
		r.state.Progress = "100%"
		r.state.Percent = 100
		r.state.Speed = ""
		r.state.ETA = ""
		files, bytes := summarizeFolder(folder)
		if files == 1 {
			r.state.Message = fmt.Sprintf("Download complete (1 file, %s).", formatBytes(bytes))
		} else if files > 1 {
			r.state.Message = fmt.Sprintf("Download complete (%d files, %s).", files, formatBytes(bytes))
		} else {
			r.state.Message = "Download complete."
		}
		r.state.Events = appendEvent(r.state.Events, r.state.Message)
	}
	r.saveLocked()
}

func (r *Receiver) authorized(q *http.Request) bool {
	cookie, err := q.Cookie("receiver")
	return err == nil && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.session)) == 1
}

func (r *Receiver) touch() {
	r.mu.Lock()
	r.lastUse = time.Now()
	r.mu.Unlock()
}

func (r *Receiver) handle(w http.ResponseWriter, q *http.Request) {
	if q.Host != r.host {
		http.Error(w, "Invalid host", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	if q.URL.Path == "/status" && q.Method == http.MethodGet {
		if !r.authorized(q) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		r.touch()
		s := r.snapshot()
		r.mu.Lock()
		canRetry := !s.Active && r.lastLink != "" && (s.Phase == "error" || s.Phase == "stopped")
		r.mu.Unlock()
		var elapsed int64
		if s.StartedAt > 0 {
			if s.Active {
				elapsed = time.Now().Unix() - s.StartedAt
			} else if s.UpdatedAt >= s.StartedAt {
				elapsed = s.UpdatedAt - s.StartedAt
			}
			if elapsed < 0 {
				elapsed = 0
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"phase":       s.Phase,
			"message":     s.Message,
			"progress":    s.Progress,
			"percent":     s.Percent,
			"transferred": s.Transferred,
			"speed":       s.Speed,
			"eta":         s.ETA,
			"peers":       s.Peers,
			"filename":    s.Filename,
			"folder":      s.Folder,
			"elapsed_sec": elapsed,
			"updated_at":  s.UpdatedAt,
			"events":      s.Events,
			"active":      s.Active,
			"can_retry":   canRetry,
		})
		return
	}
	if q.URL.Path != "/" || (q.Method != http.MethodGet && q.Method != http.MethodPost) {
		http.NotFound(w, q)
		return
	}
	var alert string
	if q.Method == http.MethodPost {
		if origin := q.Header.Get("Origin"); origin != "" && origin != "null" && origin != "http://"+r.host {
			http.Error(w, "Invalid origin", http.StatusForbidden)
			return
		}
		q.Body = http.MaxBytesReader(w, q.Body, 16*1024)
		if q.ParseForm() != nil {
			http.Error(w, "Form too large or invalid", http.StatusBadRequest)
			return
		}
		if !r.authorized(q) {
			r.mu.Lock()
			if time.Now().Before(r.blockedUntil) {
				alert = "Too many incorrect codes. Wait 60 seconds."
			} else if subtle.ConstantTimeCompare([]byte(q.Form.Get("pin")), []byte(r.state.PIN)) == 1 {
				r.failedLogins = 0
				r.lastUse = time.Now()
				http.SetCookie(w, &http.Cookie{Name: "receiver", Value: r.session, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
				r.mu.Unlock()
				http.Redirect(w, q, "/", http.StatusSeeOther)
				return
			} else {
				r.failedLogins++
				alert = "Incorrect code."
				if r.failedLogins >= 5 {
					r.blockedUntil = time.Now().Add(60 * time.Second)
					r.failedLogins = 0
				}
			}
			r.mu.Unlock()
		} else {
			if subtle.ConstantTimeCompare([]byte(q.Form.Get("csrf")), []byte(r.csrf)) != 1 {
				http.Error(w, "Invalid form session. Reload the page and try again.", http.StatusForbidden)
				return
			}
			r.touch()
			switch q.Form.Get("action") {
			case "download":
				link, err := normalizeLink(q.Form.Get("link"))
				if err == nil {
					err = r.start(link, q.Form.Get("label"))
				}
				if err != nil {
					alert = err.Error()
				}
			case "retry":
				r.mu.Lock()
				link, label := r.lastLink, r.lastLabel
				r.mu.Unlock()
				if link == "" {
					alert = "No previous download to resume."
				} else if err := r.start(link, label); err != nil {
					alert = err.Error()
				}
			case "cancel":
				r.mu.Lock()
				if r.cancel != nil {
					r.cancel()
				}
				r.mu.Unlock()
			}
			if alert == "" {
				http.Redirect(w, q, "/", http.StatusSeeOther)
				return
			}
		}
	}
	authed := r.authorized(q)
	if authed {
		r.touch()
	}
	s := r.snapshot()
	r.mu.Lock()
	canRetry := !s.Active && r.lastLink != "" && (s.Phase == "error" || s.Phase == "stopped")
	r.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, map[string]any{"Authorized": authed, "Alert": alert, "State": s, "CanRetry": canRetry, "CSRF": r.csrf})
}

var page = template.Must(template.New("page").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ink Transfer</title><style>
:root{color-scheme:light dark;font:16px system-ui;--accent:#2563eb;--ok:#16a34a;--err:#dc2626;--border:#8886}body{max-width:34rem;margin:1.5rem auto;padding:0 1rem}h1{font-size:1.5rem;margin:.2rem 0 1rem}label{display:block;margin:1rem 0 .35rem;font-weight:500}.field-head{display:flex;justify-content:space-between;align-items:baseline;gap:.5rem}.mini{width:auto;margin:0;padding:.2rem .55rem;font-size:.82rem;font-weight:500;border-radius:.35rem}textarea,input,button{box-sizing:border-box;font:inherit;width:100%;padding:.8rem;border:1px solid var(--border);border-radius:.5rem}textarea:focus,input:focus{outline:2px solid var(--accent);outline-offset:1px}textarea{resize:vertical;min-height:4.5rem}button{margin:.9rem 0;font-weight:600;cursor:pointer}button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}button.danger{border-color:var(--err);color:var(--err);background:transparent}button:disabled{opacity:.55;cursor:not-allowed}section{border:1px solid var(--border);border-radius:.6rem;padding:1rem;margin:1rem 0}section.phase-complete{border-color:var(--ok)}section.phase-error{border-color:var(--err)}small{display:block;line-height:1.45;opacity:.8}.alert{font-weight:600;color:var(--err)}.row{display:flex;justify-content:space-between;align-items:center;gap:.5rem}.live{font-size:.82rem;opacity:.85;white-space:nowrap}progress{width:100%;height:.85rem;margin:.6rem 0}progress::-webkit-progress-value{background:var(--accent)}progress::-moz-progress-bar{background:var(--accent)}.stats{display:grid;grid-template-columns:1fr 1fr;gap:.35rem .8rem;font-size:.92rem;margin:.5rem 0}.stats div:empty{display:none}.meta{font-size:.86rem;opacity:.85;word-break:break-word;margin:.25rem 0}.log{font:12px/1.45 ui-monospace,monospace;margin:.7rem 0 0;padding:.5rem .65rem;border-top:1px solid var(--border);white-space:pre-wrap;word-break:break-word;opacity:.88}.log:empty{display:none}.pin-input{font-size:1.5rem;letter-spacing:.35em;text-align:center}
</style></head><body><h1>Ink Transfer</h1>{{if .Alert}}<p class="alert" role="alert">{{.Alert}}</p>{{end}}{{if .Authorized}}<section id="status-card" aria-live="polite"><div class="row"><strong id="message">{{.State.Message}}</strong><span class="live" id="conn">Live</span></div><progress id="bar" max="100" {{if not .State.Active}}hidden{{end}}></progress><div class="stats"><div id="progress">{{.State.Progress}}</div><div id="speed">{{.State.Speed}}</div><div id="transferred">{{.State.Transferred}}</div><div id="eta">{{.State.ETA}}</div><div id="peers">{{.State.Peers}}</div><div id="elapsed"></div></div><div class="meta" id="filename">{{.State.Filename}}</div><div class="meta" id="folder">{{.State.Folder}}</div><div class="log" id="events"></div><form method="post" id="retry" {{if not .CanRetry}}hidden{{end}}><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="primary" name="action" value="retry">Retry / Resume download</button></form><form method="post" id="cancel" {{if not .State.Active}}hidden{{end}}><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="danger" name="action" value="cancel">Stop download</button></form></section><form method="post" id="dl-form"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="download"><div class="field-head"><label for="link">Magnet link, info hash, or download URL</label><button type="button" class="mini" id="clear-btn" hidden>Clear</button></div><textarea id="link" name="link" required placeholder="Paste link or info hash, then press Enter" spellcheck="false" autocapitalize="off" enterkeyhint="go" {{if not .State.Active}}autofocus{{end}}></textarea><label for="label">Audiobook name (optional)</label><input id="label" name="label" maxlength="64" placeholder="Auto-filled from link if available" enterkeyhint="go"><button type="submit" id="submit-btn" class="primary" {{if .State.Active}}disabled{{end}}>Download on Kindle</button></form><small>Tip: press Enter to start. Destination: /Audiobooks on the Kindle. Use files you have permission to download.</small><script>
const dlForm=document.getElementById('dl-form'),linkEl=document.getElementById('link'),labelEl=document.getElementById('label'),submitBtn=document.getElementById('submit-btn'),clearBtn=document.getElementById('clear-btn'),card=document.getElementById('status-card');
let activeJob={{if .State.Active}}true{{else}}false{{end}};
function suggestName(v){
  const s=v.trim();
  if(!s)return '';
  try{
    if(/^magnet:\?/i.test(s)){
      const u=new URL(s);
      const dn=u.searchParams.get('dn');
      if(dn)return dn.replace(/\+/g,' ').trim().slice(0,64);
    }else if(/^https?:\/\//i.test(s)){
      const u=new URL(s);
      const seg=decodeURIComponent(u.pathname.split('/').pop()||'').replace(/\.[a-z0-9]{1,5}$/i,'');
      if(seg&&seg.length>2)return seg.replace(/[_+]+/g,' ').trim().slice(0,64);
    }
  }catch(e){}
  return '';
}
function syncLinkControls(){
  clearBtn.hidden=!linkEl.value.trim();
  if(!labelEl.value.trim()){
    const name=suggestName(linkEl.value);
    if(name)labelEl.value=name;
  }
}
linkEl.addEventListener('input',syncLinkControls);
linkEl.addEventListener('paste',()=>setTimeout(syncLinkControls,0));
clearBtn.addEventListener('click',()=>{linkEl.value='';labelEl.value='';clearBtn.hidden=true;linkEl.focus();});
linkEl.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){
    e.preventDefault();
    if(!activeJob&&linkEl.value.trim()){
      linkEl.value=linkEl.value.trim();
      dlForm.requestSubmit();
    }
  }
});
dlForm.addEventListener('submit',()=>{
  linkEl.value=linkEl.value.trim();
  submitBtn.disabled=true;
  submitBtn.textContent='Starting…';
});
function fmtDur(s){if(!s||s<0)return '';const m=Math.floor(s/60),r=s%60;return m>0?('Elapsed: '+m+'m '+String(r).padStart(2,'0')+'s'):('Elapsed: '+r+'s');}
async function refresh(){
  const conn=document.getElementById('conn');
  try{
    const r=await fetch('/status',{cache:'no-store'});
    if(!r.ok){conn.textContent='Disconnected';return;}
    const s=await r.json();
    activeJob=!!s.active;
    conn.textContent=s.active?'Live ●':'Idle';
    card.className=s.phase?('phase-'+s.phase):'';
    document.getElementById('message').textContent=s.message||'';
    const bar=document.getElementById('bar');
    if(s.active||s.phase==='complete'){
      bar.hidden=false;
      if(typeof s.percent==='number'&&s.percent>=0){bar.value=s.percent;}
      else{bar.removeAttribute('value');}
    }else{bar.hidden=true;}
    document.getElementById('progress').textContent=s.progress?('Progress: '+s.progress):'';
    document.getElementById('transferred').textContent=s.transferred?('Data: '+s.transferred):'';
    document.getElementById('speed').textContent=s.speed?('Speed: '+s.speed):'';
    document.getElementById('eta').textContent=s.eta?('ETA: '+s.eta):'';
    document.getElementById('peers').textContent=s.peers?('Peers: '+s.peers):'';
    document.getElementById('elapsed').textContent=fmtDur(s.elapsed_sec);
    document.getElementById('filename').textContent=s.filename?('File: '+s.filename):'';
    document.getElementById('folder').textContent=s.folder?('Folder: /Audiobooks/'+s.folder):'';
    document.getElementById('events').textContent=Array.isArray(s.events)?s.events.join('\n'):'';
    document.getElementById('retry').hidden=!s.can_retry;
    document.getElementById('cancel').hidden=!s.active;
    submitBtn.disabled=s.active;
    submitBtn.textContent=s.active?'Download in progress…':'Download on Kindle';
    document.title=s.active?(s.progress?(s.progress+' • Ink Transfer'):'Downloading… • Ink Transfer'):(s.phase==='complete'?'Done • Ink Transfer':'Ink Transfer');
  }catch(e){conn.textContent='Reconnecting…';}
}
refresh();setInterval(refresh,1500);
</script>{{else}}<form method="post" id="pin-form"><label for="pin">Enter the 4-digit code shown on your Kindle</label><input id="pin" class="pin-input" name="pin" inputmode="numeric" autocomplete="one-time-code" maxlength="4" pattern="[0-9]{4}" required autofocus enterkeyhint="go"><button class="primary" id="pin-btn">Connect</button></form><script>
const pf=document.getElementById('pin-form'),pi=document.getElementById('pin'),pb=document.getElementById('pin-btn');
pi.addEventListener('input',()=>{
  pi.value=pi.value.replace(/\D+/g,'').slice(0,4);
  if(pi.value.length===4){pb.disabled=true;pb.textContent='Connecting…';pf.submit();}
});
</script>{{end}}</body></html>`))

func pokeKindleKeepalive() {
	lipc := "/usr/bin/lipc-set-prop"
	if _, err := os.Stat(lipc); err != nil {
		var err2 error
		lipc, err2 = exec.LookPath("lipc-set-prop")
		if err2 != nil {
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, lipc, "com.lab126.powerd", "touchScreenSaverTimeout", "1").Run()
}

func run() error {
	var r Receiver
	var listenAddress string
	var kindleFirewall bool
	var bundledEngine string
	var provisionEngine bool
	flag.StringVar(&r.stateDir, "state-dir", "", "Receiver data directory")
	flag.StringVar(&r.downloadDir, "download-dir", "", "Download directory")
	flag.StringVar(&r.aria2, "aria2", "", "Path to download engine")
	flag.StringVar(&r.ca, "ca", "", "Path to CA bundle")
	flag.StringVar(&listenAddress, "listen", "", "Optional listen address for local development")
	flag.BoolVar(&kindleFirewall, "kindle-firewall", false, "Allow the local receiver through the Kindle firewall only while running")
	flag.BoolVar(&provisionEngine, "provision-engine", false, "Verify or provision the pinned ARM download engine in the data directory")
	flag.StringVar(&bundledEngine, "bundled-engine", "", "Optional engine from a previous plugin version")
	flag.Parse()
	if r.stateDir == "" || r.downloadDir == "" || r.aria2 == "" || r.ca == "" {
		return errors.New("Required paths are missing.")
	}
	if err := os.MkdirAll(r.stateDir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(r.stateDir, "receiver.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("Receiver already running.")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	fail := func(err error) error { _ = writeState(r.stateDir, State{Message: err.Error()}); return err }
	if err := os.MkdirAll(r.downloadDir, 0700); err != nil {
		return fail(errors.New("Could not create Audiobooks folder."))
	}
	if provisionEngine {
		_ = writeState(r.stateDir, State{Message: "Preparing the verified download engine…"})
		if err := ensureEngine(r.aria2, bundledEngine, r.ca); err != nil {
			return fail(err)
		}
	} else if _, err := os.Stat(r.aria2); err != nil {
		return fail(errors.New("Download engine is missing."))
	}
	if listenAddress == "" {
		ip, err := chooseAddress()
		if err != nil {
			return fail(err)
		}
		listenAddress = net.JoinHostPort(ip, "8765")
	}
	ln, err := net.Listen("tcp4", listenAddress)
	if err != nil {
		return fail(errors.New("Could not start the local receiver."))
	}
	defer ln.Close()
	if kindleFirewall {
		cleanup, err := openKindleFirewall(r.stateDir, ln.Addr())
		if err != nil {
			return fail(err)
		}
		defer cleanup()
	}
	secret := make([]byte, 64)
	if _, err = rand.Read(secret); err != nil {
		return fail(errors.New("Could not generate a pairing session."))
	}
	pin, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return fail(err)
	}
	r.host = ln.Addr().String()
	r.session = hex.EncodeToString(secret[:32])
	r.csrf = hex.EncodeToString(secret[32:])
	r.lastUse = time.Now()
	r.state = State{PID: os.Getpid(), URL: "http://" + r.host, PIN: fmt.Sprintf("%04d", pin.Int64()), Phase: "idle", Percent: -1, Message: "Ready for a link."}
	if err = writeState(r.stateDir, r.state); err != nil {
		return err
	}
	server := &http.Server{Handler: http.HandlerFunc(r.handle), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ln) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastKeepalive time.Time
	var result error
loop:
	for {
		select {
		case err := <-serveErr:
			if !errors.Is(err, http.ErrServerClosed) {
				result = err
			}
			break loop
		case <-signals:
			break loop
		case <-ticker.C:
			if stop, err := os.ReadFile(filepath.Join(r.stateDir, "stop")); err == nil && subtle.ConstantTimeCompare(stop, []byte(r.state.PIN)) == 1 {
				break loop
			}
			r.mu.Lock()
			active := r.state.Active
			idle := !active && time.Since(r.lastUse) > 20*time.Minute
			if active && freeBytes(r.downloadDir) < reserveBytes && r.cancel != nil {
				r.cancel()
			}
			r.mu.Unlock()
			if kindleFirewall && active && time.Since(lastKeepalive) >= 60*time.Second {
				lastKeepalive = time.Now()
				go pokeKindleKeepalive()
			}
			if idle {
				break loop
			}
		}
	}
	_ = server.Close()
	r.mu.Lock()
	if r.cancel != nil {
		r.cancel()
	}
	done := r.jobDone
	r.mu.Unlock()
	if done != nil {
		<-done
	}
	_ = writeState(r.stateDir, State{Message: "Receiver stopped."})
	return result
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Downloader could not start.")
		os.Exit(1)
	}
}
