package sysproxy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type serviceSnapshot struct {
	Service    string `json:"service"`
	WebEnabled bool   `json:"web_enabled"`
	WebServer  string `json:"web_server"`
	WebPort    int    `json:"web_port"`
	SecEnabled bool   `json:"sec_enabled"`
	SecServer  string `json:"sec_server"`
	SecPort    int    `json:"sec_port"`
	SocksEn    bool   `json:"socks_enabled"`
	SocksSrv   string `json:"socks_server"`
	SocksPort  int    `json:"socks_port"`
}

// Enable configures macOS active network services to route HTTP, HTTPS, and SOCKS5 traffic
// through 127.0.0.1:port after saving a crash-safe backup of prior settings.
func Enable(backupPath string, port int) ([]string, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	services, err := listActiveServices()
	if err != nil {
		return nil, err
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("no active macOS network services found")
	}

	// Only write backup if one doesn't already exist from an unclean exit
	if backupPath != "" {
		if _, statErr := os.Stat(backupPath); os.IsNotExist(statErr) {
			var snaps []serviceSnapshot
			for _, svc := range services {
				snaps = append(snaps, captureService(svc))
			}
			_ = os.MkdirAll(filepath.Dir(backupPath), 0o700)
			if data, mErr := json.MarshalIndent(snaps, "", "  "); mErr == nil {
				_ = os.WriteFile(backupPath, data, 0o600)
			}
		}
	}

	p := strconv.Itoa(port)
	var configured []string
	var lastErr error
	for _, svc := range services {
		if err := runNetSetup("-setwebproxy", svc, "127.0.0.1", p); err != nil {
			lastErr = err
			continue
		}
		_ = runNetSetup("-setwebproxystate", svc, "on")
		_ = runNetSetup("-setsecurewebproxy", svc, "127.0.0.1", p)
		_ = runNetSetup("-setsecurewebproxystate", svc, "on")
		_ = runNetSetup("-setsocksfirewallproxy", svc, "127.0.0.1", p)
		_ = runNetSetup("-setsocksfirewallproxystate", svc, "on")
		_ = runNetSetup("-setproxybypassdomains", svc, "127.0.0.1", "localhost", "*.local", "169.254/16")
		configured = append(configured, svc)
	}
	if len(configured) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return configured, nil
}

// Disable restores macOS proxy settings from backupPath (or turns off 127.0.0.1 proxies if no backup exists).
func Disable(backupPath string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if backupPath != "" {
		if data, err := os.ReadFile(backupPath); err == nil {
			var snaps []serviceSnapshot
			if json.Unmarshal(data, &snaps) == nil && len(snaps) > 0 {
				for _, s := range snaps {
					restoreService(s)
				}
				_ = os.Remove(backupPath)
				return nil
			}
		}
	}

	services, _ := listActiveServices()
	for _, svc := range services {
		_ = runNetSetup("-setwebproxystate", svc, "off")
		_ = runNetSetup("-setsecurewebproxystate", svc, "off")
		_ = runNetSetup("-setsocksfirewallproxystate", svc, "off")
	}
	return nil
}

func listActiveServices() ([]string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func captureService(svc string) serviceSnapshot {
	snap := serviceSnapshot{Service: svc}
	snap.WebEnabled, snap.WebServer, snap.WebPort = readProxyInfo("-getwebproxy", svc)
	snap.SecEnabled, snap.SecServer, snap.SecPort = readProxyInfo("-getsecurewebproxy", svc)
	snap.SocksEn, snap.SocksSrv, snap.SocksPort = readProxyInfo("-getsocksfirewallproxy", svc)
	return snap
}

func restoreService(s serviceSnapshot) {
	if s.WebEnabled && s.WebServer != "" && s.WebServer != "127.0.0.1" && s.WebPort > 0 {
		_ = runNetSetup("-setwebproxy", s.Service, s.WebServer, strconv.Itoa(s.WebPort))
		_ = runNetSetup("-setwebproxystate", s.Service, "on")
	} else {
		_ = runNetSetup("-setwebproxystate", s.Service, "off")
	}

	if s.SecEnabled && s.SecServer != "" && s.SecServer != "127.0.0.1" && s.SecPort > 0 {
		_ = runNetSetup("-setsecurewebproxy", s.Service, s.SecServer, strconv.Itoa(s.SecPort))
		_ = runNetSetup("-setsecurewebproxystate", s.Service, "on")
	} else {
		_ = runNetSetup("-setsecurewebproxystate", s.Service, "off")
	}

	if s.SocksEn && s.SocksSrv != "" && s.SocksSrv != "127.0.0.1" && s.SocksPort > 0 {
		_ = runNetSetup("-setsocksfirewallproxy", s.Service, s.SocksSrv, strconv.Itoa(s.SocksPort))
		_ = runNetSetup("-setsocksfirewallproxystate", s.Service, "on")
	} else {
		_ = runNetSetup("-setsocksfirewallproxystate", s.Service, "off")
	}
}

func readProxyInfo(flag, svc string) (enabled bool, server string, port int) {
	out, err := exec.Command("/usr/sbin/networksetup", flag, svc).Output()
	if err != nil {
		return false, "", 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "Enabled":
			enabled = strings.EqualFold(v, "Yes")
		case "Server":
			server = v
		case "Port":
			port, _ = strconv.Atoi(v)
		}
	}
	return enabled, server, port
}

func runNetSetup(args ...string) error {
	cmd := exec.Command("/usr/sbin/networksetup", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("networksetup %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
