package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const engineURL = "https://github.com/abcfy2/aria2-static-build/releases/download/1.37.0/aria2-arm-linux-musleabi_static.zip"
const engineArchiveSHA256 = "d6c420680c6e7df6dd4e742683b70afc60e86b42fa68d3e9c17b35a82f71b0a2"
const engineBinarySHA256 = "96d0453efa8c0be535c3cd6b7d7f505c3d03b1328c7622d542899fe47893b85e"

func matchesDigest(data []byte, expected string) bool {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == expected
}

// The engine is kept outside the plugin directory so a Storefront update can
// replace the plugin without downloading or redistributing the engine again.
func ensureEngine(target, bundled, ca string) error {
	if data, err := os.ReadFile(target); err == nil && matchesDigest(data, engineBinarySHA256) {
		return nil
	}
	if bundled != "" {
		if data, err := os.ReadFile(bundled); err == nil && matchesDigest(data, engineBinarySHA256) {
			return saveEngine(target, data)
		}
	}
	certs, err := os.ReadFile(ca)
	if err != nil {
		return errors.New("Could not read the CA certificate bundle.")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certs) {
		return errors.New("Could not load the CA certificate bundle.")
	}
	client := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	resp, err := client.Get(engineURL)
	if err != nil {
		return errors.New("Could not download the verified ARM download engine. Check Wi-Fi and the device date.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("The download engine's original release is unavailable.")
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, 6*1024*1024+1))
	if err != nil || len(archive) > 6*1024*1024 || !matchesDigest(archive, engineArchiveSHA256) {
		return errors.New("Download engine archive failed its checksum check.")
	}
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return errors.New("Could not read the download engine archive.")
	}
	for _, f := range z.File {
		if f.Name != "aria2c" || !f.Mode().IsRegular() {
			continue
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(in, 14*1024*1024+1))
		_ = in.Close()
		if err != nil || len(data) > 14*1024*1024 || !matchesDigest(data, engineBinarySHA256) {
			return errors.New("Download engine binary failed its checksum check.")
		}
		return saveEngine(target, data)
	}
	return errors.New("The verified archive does not contain the download engine.")
}

func saveEngine(target string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0700); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}
