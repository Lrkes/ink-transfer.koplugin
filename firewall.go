package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// A Kindle's stock firewall drops unsolicited TCP traffic. Only the local
// listener is exposed, and the two exact temporary rules are removed on exit.
type firewallRule struct {
	Address string `json:"address"`
	Subnet  string `json:"subnet"`
	Port    int    `json:"port"`
}

func (r firewallRule) valid() bool {
	ip := net.ParseIP(r.Address)
	_, subnet, err := net.ParseCIDR(r.Subnet)
	return ip != nil && ip.To4() != nil && ip.IsPrivate() && err == nil && subnet.Contains(ip) && r.Port > 0 && r.Port < 65536
}

func (r firewallRule) arguments() [][]string {
	input := []string{"INPUT", "-p", "tcp", "-s", r.Subnet, "-d", r.Address, "--dport", strconv.Itoa(r.Port), "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED", "-j", "ACCEPT"}
	output := []string{"OUTPUT", "-p", "tcp", "-s", r.Address, "-d", r.Subnet, "--sport", strconv.Itoa(r.Port), "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"}
	return [][]string{input, output}
}

func firewallForListener(a net.Addr) (firewallRule, error) {
	host, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return firewallRule{}, err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return firewallRule{}, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsPrivate() || ip.To4() == nil {
		return firewallRule{}, errors.New("Receiver must listen on a local IPv4 Wi-Fi address.")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return firewallRule{}, err
	}
	for _, a := range addrs {
		address, subnet, err := net.ParseCIDR(a.String())
		if err == nil && address.Equal(ip) {
			r := firewallRule{Address: host, Subnet: subnet.String(), Port: p}
			if r.valid() {
				return r, nil
			}
		}
	}
	return firewallRule{}, errors.New("Could not find the Wi-Fi subnet for the receiver.")
}

func findIPTables() (string, error) {
	if path, err := exec.LookPath("iptables"); err == nil {
		return path, nil
	}
	for _, path := range []string{"/sbin/iptables", "/usr/sbin/iptables"} {
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", errors.New("Kindle iptables was not found.")
}

func deleteFirewallRules(binary string, r firewallRule) {
	if !r.valid() {
		return
	}
	for _, spec := range r.arguments() {
		_ = exec.Command(binary, append([]string{"-D"}, spec...)...).Run()
	}
}

func openKindleFirewall(stateDir string, a net.Addr) (func(), error) {
	binary, err := findIPTables()
	if err != nil {
		return nil, err
	}
	marker := filepath.Join(stateDir, "firewall.json")
	if old, err := os.ReadFile(marker); err == nil {
		var stale firewallRule
		if json.Unmarshal(old, &stale) == nil && stale.valid() {
			deleteFirewallRules(binary, stale)
		}
		_ = os.Remove(marker)
	}
	rule, err := firewallForListener(a)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(rule)
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(marker, data, 0600); err != nil {
		return nil, err
	}
	cleanup := func() { deleteFirewallRules(binary, rule); _ = os.Remove(marker) }
	for _, spec := range rule.arguments() {
		args := append([]string{"-I", spec[0], "1"}, spec[1:]...)
		if out, err := exec.Command(binary, args...).CombinedOutput(); err != nil {
			cleanup()
			return nil, fmt.Errorf("Could not open the Kindle's local receiver port: %s (%v)", strings.TrimSpace(string(out)), err)
		}
	}
	return cleanup, nil
}
