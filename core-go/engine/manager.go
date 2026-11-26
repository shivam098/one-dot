package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shivam098/one-dot/core-go/doh"
	"github.com/shivam098/one-dot/core-go/proxy"
	"github.com/shivam098/one-dot/core-go/sysproxy"
	"github.com/shivam098/one-dot/core-go/warp"
)

// ConnectConfig specifies desired tunnel/bypass configuration.
type ConnectConfig struct {
	Mode        proxy.Mode     `json:"mode"`
	Family      doh.FamilyMode `json:"family"`
	SystemProxy bool           `json:"system_proxy"`
	ProxyPort   int            `json:"proxy_port,omitempty"`
	DNSPort     int            `json:"dns_port,omitempty"`
}

// TraceInfo captures live Cloudflare edge trace telemetry routed through the active engine.
type TraceInfo struct {
	PublicIP  string `json:"public_ip"`
	Colo      string `json:"colo"`
	Country   string `json:"country"`
	WARPState string `json:"warp_state"` // "on", "plus", or "off"
	TLS       string `json:"tls"`
	LatencyMs int64  `json:"latency_ms"`
}

// StatusSnapshot represents the full engine state exposed to UI clients.
type StatusSnapshot struct {
	State          string         `json:"state"` // "disconnected", "connecting", "connected", "error"
	Mode           proxy.Mode     `json:"mode"`
	Family         doh.FamilyMode `json:"family"`
	SystemProxy    bool           `json:"system_proxy"`
	ProxyAddr      string         `json:"proxy_addr,omitempty"`
	DNSAddr        string         `json:"dns_addr,omitempty"`
	WARPEndpoint   string         `json:"warp_endpoint,omitempty"`
	WARPDeviceID   string         `json:"warp_device_id,omitempty"`
	ActiveServices []string       `json:"active_services,omitempty"`
	BytesUp        int64          `json:"bytes_up"`
	BytesDown      int64          `json:"bytes_down"`
	ActiveConns    int64          `json:"active_conns"`
	ConnectedSince string         `json:"connected_since,omitempty"`
	LastError      string         `json:"last_error,omitempty"`
	Trace          *TraceInfo     `json:"trace,omitempty"`
}

// Manager coordinates DoH, DPI fragmentation, and Cloudflare WARP tunnel lifecycles.
type Manager struct {
	mu             sync.Mutex
	configDir      string
	state          string
	mode           proxy.Mode
	family         doh.FamilyMode
	systemProxy    bool
	resolver       *doh.Resolver
	dnsServer      *doh.UDPServer
	proxyServer    *proxy.Server
	warpTunnel     *warp.Tunnel
	warpAccount    *warp.Account
	activeServices []string
	connectedAt    time.Time
	lastError      string
	lastTrace      *TraceInfo
}

func NewManager(configDir string) *Manager {
	if configDir == "" {
		home, _ := os.UserHomeDir()
		configDir = filepath.Join(home, ".config", "onedot")
	}
	_ = os.MkdirAll(configDir, 0o700)
	// Recover cleanly if a previous session exited while macOS system proxy was enabled
	_ = sysproxy.Disable(filepath.Join(configDir, "proxy_backup.json"))

	return &Manager{
		configDir: configDir,
		state:     "disconnected",
		mode:      proxy.ModeWARP,
		family:    doh.FamilyOff,
		resolver:  doh.NewResolver(doh.FamilyOff),
	}
}

func (m *Manager) backupPath() string {
	return filepath.Join(m.configDir, "proxy_backup.json")
}

func (m *Manager) warpAccountPath() string {
	return filepath.Join(m.configDir, "warp_account.json")
}

func (m *Manager) Connect(ctx context.Context, cfg ConnectConfig) (StatusSnapshot, error) {
	m.mu.Lock()
	_ = m.stopLocked()
	if cfg.Mode == "" {
		cfg.Mode = proxy.ModeWARP
	}
	if cfg.Family == "" {
		cfg.Family = doh.FamilyOff
	}
	m.state = "connecting"
	m.mode = cfg.Mode
	m.family = cfg.Family
	m.systemProxy = cfg.SystemProxy
	m.lastError = ""
	m.lastTrace = nil
	m.resolver.SetFamilyMode(cfg.Family)
	m.mu.Unlock()

	var tun *warp.Tunnel
	var acc *warp.Account
	if cfg.Mode == proxy.ModeWARP {
		var err error
		acc, err = warp.LoadOrRegister(ctx, m.warpAccountPath(), "OneDot-macOS")
		if err != nil {
			m.failWithError(err)
			return m.Status(false), err
		}
		dnsIP := "1.1.1.1"
		switch cfg.Family {
		case doh.FamilyMalware:
			dnsIP = "1.1.1.2"
		case doh.FamilyAdult:
			dnsIP = "1.1.1.3"
		}
		tun, err = warp.StartTunnel(ctx, acc, dnsIP)
		if err != nil {
			m.failWithError(err)
			return m.Status(false), err
		}
	}

	dnsBind := fmt.Sprintf("127.0.0.1:%d", cfg.DNSPort)
	dnsSrv, err := doh.StartUDPServer(dnsBind, m.resolver)
	if err != nil {
		if tun != nil {
			tun.Close()
		}
		m.failWithError(err)
		return m.Status(false), err
	}

	proxyBind := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	proxySrv, err := proxy.Start(proxyBind, cfg.Mode, m.resolver, tun)
	if err != nil {
		_ = dnsSrv.Close()
		if tun != nil {
			tun.Close()
		}
		m.failWithError(err)
		return m.Status(false), err
	}

	var activeSvcs []string
	if cfg.SystemProxy {
		svcs, sysErr := sysproxy.Enable(m.backupPath(), proxySrv.Port())
		if sysErr != nil {
			_ = proxySrv.Close()
			_ = dnsSrv.Close()
			if tun != nil {
				tun.Close()
			}
			m.failWithError(sysErr)
			return m.Status(false), sysErr
		}
		activeSvcs = svcs
	}

	m.mu.Lock()
	m.warpAccount = acc
	m.warpTunnel = tun
	m.dnsServer = dnsSrv
	m.proxyServer = proxySrv
	m.activeServices = activeSvcs
	m.state = "connected"
	m.connectedAt = time.Now().UTC()
	m.mu.Unlock()

	// Probe live trace asynchronously / immediately with short timeout
	_, _ = m.RefreshTrace(ctx)
	return m.Status(false), nil
}

func (m *Manager) failWithError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = "error"
	m.lastError = err.Error()
}

func (m *Manager) Disconnect() StatusSnapshot {
	m.mu.Lock()
	_ = m.stopLocked()
	m.mu.Unlock()
	return m.Status(false)
}

func (m *Manager) stopLocked() error {
	if m.systemProxy {
		_ = sysproxy.Disable(m.backupPath())
	}
	if m.proxyServer != nil {
		_ = m.proxyServer.Close()
		m.proxyServer = nil
	}
	if m.dnsServer != nil {
		_ = m.dnsServer.Close()
		m.dnsServer = nil
	}
	if m.warpTunnel != nil {
		m.warpTunnel.Close()
		m.warpTunnel = nil
	}
	m.activeServices = nil
	m.state = "disconnected"
	m.connectedAt = time.Time{}
	m.lastTrace = nil
	return nil
}

func (m *Manager) RefreshTrace(ctx context.Context) (*TraceInfo, error) {
	m.mu.Lock()
	proxySrv := m.proxyServer
	m.mu.Unlock()

	transport := &http.Transport{
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if proxySrv != nil {
		pURL, _ := url.Parse("http://" + proxySrv.Addr())
		transport.Proxy = http.ProxyURL(pURL)
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	lat := time.Since(start).Milliseconds()

	info := &TraceInfo{LatencyMs: lat}
	for _, line := range strings.Split(string(body), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "ip":
			info.PublicIP = kv[1]
		case "colo":
			info.Colo = kv[1]
		case "loc":
			info.Country = kv[1]
		case "warp":
			info.WARPState = kv[1]
		case "tls":
			info.TLS = kv[1]
		}
	}

	m.mu.Lock()
	m.lastTrace = info
	m.mu.Unlock()
	return info, nil
}

func (m *Manager) Status(refreshTrace bool) StatusSnapshot {
	if refreshTrace {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		_, _ = m.RefreshTrace(ctx)
		cancel()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	snap := StatusSnapshot{
		State:          m.state,
		Mode:           m.mode,
		Family:         m.family,
		SystemProxy:    m.systemProxy,
		ActiveServices: append([]string(nil), m.activeServices...),
		LastError:      m.lastError,
		Trace:          m.lastTrace,
	}
	if !m.connectedAt.IsZero() {
		snap.ConnectedSince = m.connectedAt.Format(time.RFC3339)
	}
	if m.proxyServer != nil {
		snap.ProxyAddr = m.proxyServer.Addr()
		snap.BytesUp, snap.BytesDown, snap.ActiveConns = m.proxyServer.Stats()
	}
	if m.dnsServer != nil {
		snap.DNSAddr = m.dnsServer.Addr()
	}
	if m.warpTunnel != nil {
		snap.WARPEndpoint = m.warpTunnel.Endpoint()
	}
	if m.warpAccount != nil {
		snap.WARPDeviceID = m.warpAccount.DeviceID
	}
	return snap
}

func (m *Manager) ExportWireGuardConf(ctx context.Context) (string, error) {
	acc, err := warp.LoadOrRegister(ctx, m.warpAccountPath(), "OneDot")
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	fam := m.family
	m.mu.Unlock()

	dnsStr := "1.1.1.1, 1.0.0.1"
	switch fam {
	case doh.FamilyMalware:
		dnsStr = "1.1.1.2, 1.0.0.2"
	case doh.FamilyAdult:
		dnsStr = "1.1.1.3, 1.0.0.3"
	}
	return acc.RenderWireGuardConf(dnsStr), nil
}

// RenderAppleMobileConfig builds an Apple Configuration Profile (.mobileconfig) enabling system-wide
// Encrypted DNS (DNS-over-HTTPS) on macOS 11+ and iOS 14+ without needing paid developer entitlements.
func RenderAppleMobileConfig(family doh.FamilyMode) string {
	prof := doh.GetProfile(family)
	v4a, v4b := "1.1.1.1", "1.0.0.1"
	v6a, v6b := "2606:4700:4700::1111", "2606:4700:4700::1001"
	title := "OneDot — 1.1.1.1 Encrypted DNS"
	switch family {
	case doh.FamilyMalware:
		v4a, v4b = "1.1.1.2", "1.0.0.2"
		v6a, v6b = "2606:4700:4700::1112", "2606:4700:4700::1002"
		title = "OneDot — 1.1.1.1 for Families (Malware Blocking)"
	case doh.FamilyAdult:
		v4a, v4b = "1.1.1.3", "1.0.0.3"
		v6a, v6b = "2606:4700:4700::1113", "2606:4700:4700::1003"
		title = "OneDot — 1.1.1.1 for Families (Malware + Adult Blocking)"
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
				<key>DNSProtocol</key>
				<string>HTTPS</string>
				<key>ServerAddresses</key>
				<array>
					<string>%s</string>
					<string>%s</string>
					<string>%s</string>
					<string>%s</string>
				</array>
				<key>ServerURL</key>
				<string>%s</string>
			</dict>
			<key>PayloadDescription</key>
			<string>Encrypts all system DNS queries via Cloudflare 1.1.1.1 DNS-over-HTTPS</string>
			<key>PayloadDisplayName</key>
			<string>%s</string>
			<key>PayloadIdentifier</key>
			<string>io.github.shivam098.onedot.dns.%s</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>A1111111-B222-4333-8444-555555555555</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>ProhibitDisablement</key>
			<false/>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Configures system-wide Encrypted DNS-over-HTTPS using 1.1.1.1</string>
	<key>PayloadDisplayName</key>
	<string>%s</string>
	<key>PayloadIdentifier</key>
	<string>io.github.shivam098.onedot.profile.%s</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>F1111111-E222-4333-8444-666666666666</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, v4a, v4b, v6a, v6b, prof.Endpoint, title, string(family), title, string(family))
}
