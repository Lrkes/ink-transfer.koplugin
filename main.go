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
var percent = regexp.MustCompile(`\(([0-9]{1,3})%\)`)
var unsafeLabel = regexp.MustCompile(`[^a-zA-Z0-9 _.-]+`)

// State is shared with the KOReader menu on the local filesystem only.
type State struct {
	PID      int    `json:"pid"`
	URL      string `json:"url,omitempty"`
	PIN      string `json:"pin,omitempty"`
	Message  string `json:"message"`
	Progress string `json:"progress,omitempty"`
	Folder   string `json:"folder,omitempty"`
	Active   bool   `json:"active"`
}

type Receiver struct {
	stateDir, downloadDir, aria2, ca string
	host, session, csrf              string
	mu                               sync.Mutex
	state                            State
	lastUse                          time.Time
	failedLogins                     int
	blockedUntil                     time.Time
	cancel                           context.CancelFunc
	jobDone                          chan struct{}
}

func normalizeLink(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 12000 || strings.ContainsAny(s, "\r\n\t\x00 ") {
		return "", errors.New("Enter one complete, unbroken link or info hash.")
	}
	if infoHash.MatchString(s) {
		return "magnet:?xt=urn:btih:" + strings.ToLower(s), nil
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
				return s, nil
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
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.jobDone = make(chan struct{})
	r.state.Active = true
	r.state.Message = "Starting download…"
	r.state.Progress = ""
	r.state.Folder = filepath.Base(folder)
	r.lastUse = time.Now()
	r.saveLocked()
	go r.download(ctx, link, folder, r.jobDone)
	return nil
}

func (r *Receiver) download(ctx context.Context, link, folder string, done chan struct{}) {
	defer close(done)
	args := []string{
		"--no-conf=true", "--dir=" + folder, "--input-file=-",
		"--ca-certificate=" + r.ca, "--check-certificate=true",
		"--continue=true", "--allow-overwrite=false", "--auto-file-renaming=false",
		"--file-allocation=none", "--disk-cache=8M", "--max-concurrent-downloads=1",
		"--max-connection-per-server=2", "--split=2", "--min-split-size=4M",
		"--seed-time=0", "--bt-max-peers=24", "--bt-enable-lpd=false", "--bt-stop-timeout=300",
		"--enable-dht=true", "--dht-file-path=" + filepath.Join(r.stateDir, "dht.dat"),
		"--enable-dht6=false", "--parameterized-uri=false",
		"--console-log-level=notice", "--summary-interval=3", "--show-console-readout=false", "--enable-color=false",
	}
	cmd := exec.CommandContext(ctx, r.aria2, args...)
	cmd.Stdin = strings.NewReader(link + "\n")
	out, err := cmd.StdoutPipe()
	if err == nil {
		cmd.Stderr = cmd.Stdout
		err = cmd.Start()
	}
	if err == nil {
		scan := bufio.NewScanner(out)
		scan.Buffer(make([]byte, 4096), 256*1024)
		for scan.Scan() {
			line := scan.Text()
			if match := percent.FindStringSubmatch(line); len(match) == 2 {
				r.mu.Lock()
				p := match[1] + "%"
				if r.state.Progress != p {
					r.state.Progress = p
					r.state.Message = "Downloading…"
					r.saveLocked()
				}
				r.mu.Unlock()
			}
		}
		err = cmd.Wait()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.Active = false
	r.cancel = nil
	r.lastUse = time.Now()
	switch {
	case ctx.Err() != nil:
		r.state.Message = "Download stopped. Partial files are retained."
	case err != nil:
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			r.state.Message = fmt.Sprintf("Download failed (aria2 exit code %d). Check the link, peers, and Wi-Fi.", exit.ExitCode())
		} else {
			r.state.Message = "Could not start the download engine."
		}
	default:
		r.state.Message = "Download complete."
		r.state.Progress = "100%"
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
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"message": s.Message, "progress": s.Progress, "folder": s.Folder, "active": s.Active})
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, map[string]any{"Authorized": authed, "Alert": alert, "State": r.snapshot(), "CSRF": r.csrf})
}

var page = template.Must(template.New("page").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ink Transfer</title><style>
:root{color-scheme:light dark;font:16px system-ui}body{max-width:32rem;margin:3rem auto;padding:0 1rem}h1{font-size:1.55rem}label{display:block;margin:1.1rem 0 .4rem}textarea,input,button{box-sizing:border-box;font:inherit;width:100%;padding:.85rem;border:1px solid #999;border-radius:.5rem}textarea{resize:vertical;min-height:6rem}button{margin:1rem 0;font-weight:600;cursor:pointer}section{border:1px solid #999;border-radius:.5rem;padding:1rem;margin:1.2rem 0}small{display:block;line-height:1.5}.alert{font-weight:bold}
</style></head><body><h1>Ink Transfer</h1>{{if .Alert}}<p class="alert" role="alert">{{.Alert}}</p>{{end}}{{if .Authorized}}<form method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><label for="link">Magnet link, info hash, or download URL</label><textarea id="link" name="link" required placeholder="Paste link here" spellcheck="false" autocapitalize="off"></textarea><label for="label">Audiobook name (optional)</label><input id="label" name="label" maxlength="64"><button type="submit" name="action" value="download">Download on Kindle</button></form><small>Use files you have permission to download. Destination: Audiobooks on the Kindle.</small><section aria-live="polite"><strong id="message">{{.State.Message}}</strong><div id="progress">{{.State.Progress}}</div><div id="folder">{{.State.Folder}}</div><form method="post" id="cancel" {{if not .State.Active}}hidden{{end}}><input type="hidden" name="csrf" value="{{.CSRF}}"><button name="action" value="cancel">Stop download</button></form></section><script>async function refresh(){try{const r=await fetch('/status',{cache:'no-store'});if(!r.ok)return;const s=await r.json();for(const k of ['message','progress','folder'])document.getElementById(k).textContent=s[k]||'';document.getElementById('cancel').hidden=!s.active;}catch(e){}}setInterval(refresh,2000);</script>{{else}}<form method="post"><label for="pin">Enter the code displayed on your Kindle</label><input id="pin" name="pin" inputmode="numeric" autocomplete="one-time-code" maxlength="4" pattern="[0-9]{4}" required><button>Connect</button></form>{{end}}</body></html>`))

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
	r.state = State{PID: os.Getpid(), URL: "http://" + r.host, PIN: fmt.Sprintf("%04d", pin.Int64()), Message: "Ready for a link."}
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
			idle := !r.state.Active && time.Since(r.lastUse) > 20*time.Minute
			if r.state.Active && freeBytes(r.downloadDir) < reserveBytes && r.cancel != nil {
				r.cancel()
			}
			r.mu.Unlock()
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
